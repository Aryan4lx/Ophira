# Test 420: kill-chain narrative line in the case draft (Get-CaseNarrative)
# One ATT&CK-stage line: which stages the detections touch, which were checked-but-empty.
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

# ---- harness: stubs + narrative extraction ----
$script:caseCsv = @{}
function Save-Rows { param([string]$Name, [object]$Rows) $null = $Name }
function Write-CaseLog { param([string]$Message, [string]$Color = 'Gray') $null = $Color; $null = $Message }
function Import-CaseCsv { param([string]$Name) if (-not $script:caseCsv.ContainsKey($Name)) { return @() }
    $v = $script:caseCsv[$Name]
    if ($v -is [System.Collections.Generic.List[object]]) { return $v.ToArray() }
    return @($v) }
function Test-CaseCsv { param([string]$Name) $script:caseCsv.ContainsKey($Name) }
Invoke-Expression (Get-Fn 'Get-InvariantDate')
Invoke-Expression (Get-Fn 'Get-AttackStageMap')
Invoke-Expression (Get-Fn 'Get-CaseNarrative')

$Computer = 'DESKTOP-EX01'
$script:HostRole = 'Workstation'
$StartTime = [datetime]::new(2026, 11, 15, 10, 30, 0)
$ScriptVersion = '7.0'
$CsvDir = Join-Path $env:TEMP 'ophira_v420_nocase'  # focus_terms.json absent -> focus block skipped

function New-Verdict {
    [pscustomobject]@{ Level = 'SUSPICIOUS'; ConfidencePercent = 40; CoverageSourcesCollected = 10; CoverageSourcesTotal = 42
        OwnerLine = 'test owner line'; AnalystOverride = ''
        Signals = @([pscustomobject]@{ Signal = 'Hunt techniques (2 fired)'; Weight = 2; Count = 2; Detail = '' })
        Coverage = @(); Caveats = @() }
}

function Draft-Lines {
    $script:Verdict = New-Verdict
    @(Get-CaseNarrative)
}

# T1: fired stages named in kill-chain order + honest empty-stage wording
$script:caseCsv = @{ hunt_findings = @(
    [pscustomobject]@{ Rule = 'DGA/NXDomain storm from one process'; Severity = 'medium'; Entity = 'x'; Evidence = 'x'; Attck = 'T1568.002' }
    [pscustomobject]@{ Rule = 'Hidden run-key valuename write'; Severity = 'medium'; Entity = 'x'; Evidence = 'x'; Attck = 'T1112' }
) }
$d = Draft-Lines
$kc = @($d | Where-Object { $_ -like 'ATTACK CHAIN:*' })
Check "T1: ATTACK CHAIN line present when findings exist" ($kc.Count -eq 1)
if ($kc.Count -eq 1) {
    Check "T2: fired stages named (Persistence before Command and control)" ($kc[0] -match 'Persistence.*Command and control' -and $kc[0] -notmatch 'Command and control.*Persistence')
    Check "T3: honest empty-stage caveat wording" ($kc[0] -match 'no findings, not')
    Check "T4: quiet stage counted (12 mapped - 3 fired = 9; 'Hidden' matches evasion too)" ($kc[0] -match '\b9 other stage')
}

# T5: no hunt findings -> no ATTACK CHAIN line at all
$script:caseCsv = @{}
$d = Draft-Lines
Check "T5: silent when there are no hunt findings" (@($d | Where-Object { $_ -like 'ATTACK CHAIN:*' }).Count -eq 0)

# T6: findings exist but none matches any stage pattern -> none-fired branch
$script:caseCsv = @{ hunt_findings = @(
    [pscustomobject]@{ Rule = 'zzz unmatched rule name'; Severity = 'low'; Entity = 'x'; Evidence = 'x'; Attck = '' }
) }
$d = Draft-Lines
$kc = @($d | Where-Object { $_ -like 'ATTACK CHAIN:*' })
Check "T6: none-fired branch names the stage count" ($kc.Count -eq 1 -and "$($kc[0])" -match 'none fired')

# P1: wiring pins - guard + placement between WHAT THE EVIDENCE SHOWS and BEST LEADS
$iShow = $script:src.IndexOf('WHAT THE EVIDENCE SHOWS')
$iKc = $script:src.IndexOf('ATTACK CHAIN: detections touch')
$iLeads = $script:src.IndexOf('BEST LEADS', $iKc)  # needle first occurs early elsewhere - anchor to the narrative block
Check "P1: kill-chain line sits between evidence and leads blocks" ($iShow -gt 0 -and $iKc -gt $iShow -and $iLeads -gt $iKc)
Check "P2: Get-Command guard so report harnesses without the stage map keep working" ($script:src.Contains("if (Get-Command Get-AttackStageMap -ErrorAction SilentlyContinue)"))

Write-Host ("RESULT: {0} passed, {1} failed" -f $script:pass, $script:fail)
if ($script:fail -gt 0) { exit 1 }
