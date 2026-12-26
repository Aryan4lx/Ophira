# test_batch4.ps1 - verdict integrity:
#   Sigma filter helpers are called directly (no silent Get-Command guards, so verdict and
#   report can never diverge on a missing helper); escalation to LIKELY COMPROMISED counts
#   distinct evidence FAMILIES, not signal rows, and derived attack chains never add weight.
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$src = Get-Content -LiteralPath (Join-Path $repo 'Ophira.ps1') -Raw
$pass = 0; $fail = 0
function Check([string]$label, [bool]$ok) {
    if ($ok) { $script:pass++; Write-Host "  [ok] $label" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  [FAIL] $label" -ForegroundColor Red }
}

$m = [regex]::Match($src, '(?s)function Get-InvariantDate \{.*?\r?\n\}')
if (-not $m.Success) { throw 'Get-InvariantDate extract failed' }
Invoke-Expression $m.Value
foreach ($n in 'Get-FindingKey', 'Get-CaseAnnotations', 'Get-CompromiseVerdict', 'Get-LvlRank', 'Test-SigmaSelfNoise', 'Remove-SigmaDuplicateEvents', 'Test-SigmaRoutineNoise') {
    $m = [regex]::Match($src, "(?s)function $n \{.*?\r?\n\}")
    if (-not $m.Success) { throw "$n extract failed" }
    Invoke-Expression $m.Value
}
$tmp = Join-Path $env:TEMP ("ophira_batch4_" + (Get-Date -Format 'HHmmss'))
New-Item -ItemType Directory -Path (Join-Path $tmp 'raw') -Force | Out-Null
$RawDir = Join-Path $tmp 'raw'
$MemDir = Join-Path $tmp 'mem'
$CaseDir = $tmp
$LogHours = 168
$script:EndpointAdmin = $true

function Import-CaseCsv([string]$name) { if ($script:fixtureRows.ContainsKey($name)) { return $script:fixtureRows[$name] }; return @() }
function Test-CaseCsv([string]$n) { return ($script:presentCsvs -contains $n) }
function Get-DotNetRelease { return 'net4 present' }
function Get-ToolsDir { return $null }
function Test-IsAdmin { return $false }

$script:presentCsvs = @()
$script:fixtureRows = @{}

$w2Defender = @([pscustomobject]@{ ThreatName = 'Trojan:Win32/Fresh'; SeverityID = 4; Source = 'live-catalog'; DetectedUTC = $null })
$w2Cred = @([pscustomobject]@{ Item = 'Auto-logon (Winlogon)'; Detail = 'user a'; Risk = 'HIGH' })

# 1) One IOC indicator across 5 surfaces = 1 family -> stays SUSPICIOUS (old: 5 strong -> LIKELY)
$script:fixtureRows = @{
    'ioc_hits_browser' = @([pscustomobject]@{ Indicator = 'evil.example.com' })
    'ioc_hits_dns'     = @([pscustomobject]@{ Query = 'evil.example.com' })
    'ioc_hits_network' = @([pscustomobject]@{ RemoteIp = '203.0.113.5' })
    'ioc_hits_mft'     = @([pscustomobject]@{ Path = 'C:\Temp\evil.exe' })
    'ioc_hits_hash'    = @([pscustomobject]@{ Process = 'evil.exe'; Path = 'C:\Temp\evil.exe' })
}
$v1 = Get-CompromiseVerdict
$s1 = @($v1.Signals | Where-Object { $_.Weight -ge 2 })
Check 'B4.1a IOC surfaces still produce 4 separate signals (dns+net share one)' ($s1.Count -eq 4)
Check 'B4.1b IOC surfaces collapse to one family' (@($s1 | Group-Object Family).Count -eq 1)
Check 'B4.1c one IOC family stays SUSPICIOUS rank 2' ($v1.LevelRank -eq 2)

# 2) TCP + DNS beaconing for one callback = 1 family -> rank 2
$script:fixtureRows = @{
    'beacon_candidates'     = @([pscustomobject]@{ Severity = 'medium'; Process = 'evil.exe'; RemoteIp = '203.0.113.9'; Port = '443'; MedianIntervalSec = '120' })
    'dns_beacon_candidates' = @([pscustomobject]@{ Severity = 'medium'; Process = 'evil.exe'; Domain = 'c2.example.com'; MedianIntervalSec = '120' })
}
$v2 = Get-CompromiseVerdict
Check 'B4.2a TCP+DNS beacon signals are one family' (@($v2.Signals | Where-Object { $_.Weight -ge 2 } | Group-Object Family).Count -eq 1)
Check 'B4.2b beacon family alone stays SUSPICIOUS rank 2' ($v2.LevelRank -eq 2)

# 3) Three genuinely distinct weight-2 families still escalate -> LIKELY COMPROMISED
$script:fixtureRows = @{
    'defender_threats' = $w2Defender
    'credential_sweep' = $w2Cred
    'ioc_hits_browser' = @([pscustomobject]@{ Indicator = 'evil.example.com' })
}
$v3 = Get-CompromiseVerdict
Check 'B4.3 three distinct families -> rank 3 LIKELY COMPROMISED' ($v3.LevelRank -eq 3)

# 4) Derived attack chains (3 distinct score-2 chains) do not add escalation weight
$script:fixtureRows = @{
    'defender_threats' = $w2Defender
    'credential_sweep' = $w2Cred
    'attack_chains'    = @(
        [pscustomobject]@{ ChainId = 'AC002'; Entity = 'bob'; EntityKind = 'account'; Stage = 'evidence'; Time = '2026-10-14 14:00:00'; Source = 'hunt_findings'; Rule = 'x'; Message = ''; Technique = ''; Detail = 'd'; Score = 2; Sources = 2; StepCount = 2; TechniquePath = 'a' }
        [pscustomobject]@{ ChainId = 'AC003'; Entity = 'carol'; EntityKind = 'account'; Stage = 'evidence'; Time = '2026-10-14 15:00:00'; Source = 'hunt_findings'; Rule = 'x'; Message = ''; Technique = ''; Detail = 'd'; Score = 2; Sources = 2; StepCount = 2; TechniquePath = 'a' }
        [pscustomobject]@{ ChainId = 'AC004'; Entity = 'dave'; EntityKind = 'account'; Stage = 'evidence'; Time = '2026-10-14 16:00:00'; Source = 'hunt_findings'; Rule = 'x'; Message = ''; Technique = ''; Detail = 'd'; Score = 2; Sources = 2; StepCount = 2; TechniquePath = 'a' }
    )
}
$v4 = Get-CompromiseVerdict
$chainSig = @($v4.Signals | Where-Object { $_.Family -eq 'Attack chain' -and $_.Weight -eq 2 })
Check 'B4.4a derived chain signal still emitted (visible)' ($chainSig.Count -eq 1)
Check 'B4.4b chain does not make a 3rd escalation family -> rank 2' ($v4.LevelRank -eq 2)

# 5) Silent guards are gone from the report + verdict Sigma filter paths
Check 'B4.5a verdict/glance guards removed' (-not $src.Contains('Get-Command Remove-SigmaDuplicateEvents') -and -not $src.Contains('Get-Command Test-SigmaRoutineNoise'))
Check 'B4.5b verdict calls Remove-SigmaDuplicateEvents directly' ($src.Contains('$hay = @(Remove-SigmaDuplicateEvents $hay | Where-Object { -not (Test-SigmaSelfNoise $_) })'))
Check 'B4.5c report calls Remove-SigmaDuplicateEvents directly' ($src.Contains('$hayRows = @(Remove-SigmaDuplicateEvents $hayRows | Where-Object { -not (Test-SigmaSelfNoise $_) })'))

Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
Write-Host ("Batch4: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }
