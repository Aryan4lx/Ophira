# test_v407.ps1 - v7.0 feature 3: analyst annotations (annotations.json in the case root)
#   FP marking ('false-positive') removes a hunt finding from the VERDICT input only
#   (report keeps every row - same honesty rule as the EcsConfigs filter),
#   'override' with rank sets LevelRank directly + carries the note in caveats.
#   Ophira stays read-only: the analyst writes annotations.json, Ophira only reads it.
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$src = Get-Content -LiteralPath (Join-Path $repo 'Ophira.ps1') -Raw
$pass = 0; $fail = 0
function Check([string]$label, [bool]$ok) {
    if ($ok) { $script:pass++; Write-Host "  [ok] $label" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  [FAIL] $label" -ForegroundColor Red }
}
function Write-CaseLog { param([string]$Message, [string]$Color = 'Gray') $null = $Color; $null = $Message }

$m = [regex]::Match($src, '(?s)function Get-InvariantDate \{.*?\r?\n\}')
if (-not $m.Success) { throw 'Get-InvariantDate extract failed' }
Invoke-Expression $m.Value
foreach ($n in 'Get-FindingKey', 'Get-CaseAnnotations', 'Get-CompromiseVerdict', 'Get-LvlRank', 'Test-SigmaSelfNoise', 'Remove-SigmaDuplicateEvents', 'Test-SigmaRoutineNoise') {
    $m = [regex]::Match($src, "(?s)function $n \{.*?\r?\n\}")
    if (-not $m.Success) { throw "$n extract failed" }
    Invoke-Expression $m.Value
}
$tmp = Join-Path $env:TEMP ("ophira_v407_" + (Get-Date -Format 'HHmmss'))
New-Item -ItemType Directory -Path (Join-Path $tmp 'raw\evtx') -Force | Out-Null
$RawDir = Join-Path $tmp 'raw'
$MemDir = Join-Path $tmp 'mem'
$CaseDir = $tmp
$global:LogHours = 168
$script:EndpointAdmin = $true

function Import-CaseCsv([string]$name) { if ($script:fixtureRows.ContainsKey($name)) { return $script:fixtureRows[$name] }; return @() }
function Test-CaseCsv([string]$n) { return ($script:presentCsvs -contains $n) }
function Get-DotNetRelease { return 'net4 present' }
function Get-ToolsDir { return $null }
function Test-IsAdmin { return $false }

$script:presentCsvs = @()
$script:fixtureRows = @{}

# ---- R1: key + reader basics ----
$k1 = Get-FindingKey ([pscustomobject]@{ Rule = 'Renamed LOLBin Usage'; Entity = 'EVIL.exe ' })
Check "R1a: Get-FindingKey trims + lowercases 'Rule|Entity'" ($k1 -eq 'renamed lolbin usage|evil.exe')
$k2 = Get-FindingKey ([pscustomobject]@{ Rule = 'Some rule'; Entity = $null })
Check "R1b: empty Entity -> 'rule|' key shape" ($k2 -eq 'some rule|')

$annPath = Join-Path $CaseDir 'annotations.json'
Check "R1c: no annotations.json -> @()" (@(Get-CaseAnnotations).Count -eq 0)
Set-Content -LiteralPath $annPath -Encoding UTF8 -Value @'
[
  { "key": "renamed lolbin usage|evil.exe", "action": "false-positive", "note": "internal build tool", "analyst": "jsmith", "time": "2026-11-29 10:00" },
  { "key": "office app spawned interpreter|winword.exe", "action": "override", "rank": 1, "note": "known DDE test fixture", "analyst": "jsmith", "time": "2026-11-29 10:05" }
]
'@
$anns = @(Get-CaseAnnotations)
Check "R1d: valid file -> 2 annotation rows with typed fields" ($anns.Count -eq 2 -and "$($anns[0].action)" -eq 'false-positive' -and "$($anns[1].rank)" -eq '1')
Set-Content -LiteralPath $annPath -Encoding UTF8 -Value '{ not json ]'
Check "R1e: corrupt json -> honest @() (never crash the verdict)" (@(Get-CaseAnnotations).Count -eq 0)
Set-Content -LiteralPath $annPath -Encoding UTF8 -Value @'
[
  { "key": "renamed lolbin usage|evil.exe", "action": "false-positive", "note": "internal build tool", "analyst": "jsmith", "time": "2026-11-29 10:00" }
]
'@

Set-Content -LiteralPath $annPath -Encoding UTF8 -Value @'
[
  { "key": "no such rule|no entity", "action": "false-positive", "note": "neutral row - must not match any fixture", "analyst": "jsmith", "time": "2026-11-29 10:00" }
]
'@

# ---- V1: FP removes the finding from the verdict INPUT only ----
# huntHi-eligible high rule alone -> 'Hunt techniques (1 fired)' weight-2 signal
$hiHunt = @([pscustomobject]@{ Found = '2026-11-15 12:05:00'; Rule = 'Renamed LOLBin usage'; Severity = 'high'; Entity = 'evil.exe'; Attck = 'T1036.007'; Evidence = 'svchost.exe resolved to evil.exe in a user-writable path'; EvidenceTime = '2026-11-15 12:05:00'; JAccount = ''; JLogonId = ''; JProcess = ''; JIp = '' })
$script:fixtureRows = @{ 'hunt_findings' = $hiHunt }
$script:presentCsvs = @('flash_process_scored', 'hayabusa_timeline', 'autoruns_runkeys', 'amcache', 'prefetch_index', 'hunt_findings')
$vFp0 = Get-CompromiseVerdict
$huntSig = @($vFp0.Signals | Where-Object { "$($_.Signal)" -match '^Hunt techniques' })
Check "V1a: control - huntHi finding really drives a 'Hunt techniques' signal (rank 2)" ($huntSig.Count -ge 1 -and $vFp0.LevelRank -ge 2)
Set-Content -LiteralPath $annPath -Encoding UTF8 -Value @'
[
  { "key": "renamed lolbin usage|evil.exe", "action": "false-positive", "note": "internal build tool", "analyst": "jsmith", "time": "2026-11-29 10:00" }
]
'@
$vFp1 = Get-CompromiseVerdict
$huntSig1 = @($vFp1.Signals | Where-Object { "$($_.Signal)" -match '^Hunt techniques' })
Check "V1b: FP annotation removes the finding from the verdict (no Hunt techniques signal -> rank 1)" ($huntSig1.Count -eq 0 -and $vFp1.LevelRank -eq 1)
Check "V1c: FP keeps coverage credit (the audit still ran)" (@($vFp1.Coverage | Where-Object { "$($_.Source)" -eq 'Hunt rules' -and "$($_.Collected)" -match 'True' }).Count -eq 1)

# ---- V2: override sets rank + carries the note ----
# cheap rank-2 case: one distinct weight-2 signal (stored WiFi demoted family uses Defender at w2? use the V1a hunt signal path: remove FP first via override-only file)
Set-Content -LiteralPath $annPath -Encoding UTF8 -Value @'
[
  { "key": "office app spawned interpreter|winword.exe", "action": "override", "rank": 1, "note": "known DDE test fixture", "analyst": "jsmith", "time": "2026-11-29 10:05" }
]
'@
$vOv = Get-CompromiseVerdict
$huntSigOv = @($vOv.Signals | Where-Object { "$($_.Signal)" -match '^Hunt techniques' })
Check "V2a: override rank 1 wins over computed rank 2" ($huntSigOv.Count -ge 1 -and $vOv.LevelRank -eq 1 -and "$($vOv.Level)" -eq 'NO EVIDENCE OF COMPROMISE')
Check "V2b: override note carried in caveats + AnalystOverride property" (@($vOv.Caveats | Where-Object { $_ -match 'ANALYST OVERRIDE' }).Count -eq 1 -and "$($vOv.AnalystOverride)" -match 'DDE test fixture')
Set-Content -LiteralPath $annPath -Encoding UTF8 -Value @'
[
  { "key": "x|y", "action": "override", "rank": 9, "note": "out of range", "analyst": "jsmith", "time": "" }
]
'@
$vOvBad = Get-CompromiseVerdict
$huntSigBad = @($vOvBad.Signals | Where-Object { "$($_.Signal)" -match '^Hunt techniques' })
Check "V2c: invalid override rank (9) ignored - computed verdict stands" ($huntSigBad.Count -ge 1 -and $vOvBad.LevelRank -ge 2 -and "$($vOvBad.AnalystOverride)" -eq '')

# ---- P1: integration pins ----
$gi = $src.IndexOf('$hunt = Import-CaseCsv ''hunt_findings''')
$gp = $src.IndexOf('$annFp')
Check "P1a: FP filter keyed off annotations sits inside Get-CompromiseVerdict" ($gi -gt 0 -and $gp -gt $gi -and ($gp - $gi) -lt 3000)
Check "P1b: report narrative carries the override line after the assessment" ($src.Contains('ANALYST OVERRIDE:'))
Check "P1c: report renders an analyst annotations table driven by annotations.json" ($src.Contains('annotations.json') -and $src.Contains('Analyst annotations'))
Check "P1d: verdict.json rides on $script:Verdict serialization (AnalystOverride flows to fleet)" ($src.Contains('ConvertTo-Json -Depth 5'))

Write-Host ""
if ($fail -eq 0) { Write-Host "test_v407: $pass passed, $fail failed" -ForegroundColor Green } else { Write-Host "test_v407: $pass passed, $fail failed" -ForegroundColor Red }
if ($fail -gt 0) { exit 1 }
