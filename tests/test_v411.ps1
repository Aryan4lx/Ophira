# Test v7.0 round 2: Markdown case summary (New-MdSummary -> case_summary.md)
# Ticket-paste digest: verdict headline, signals, top findings, entry points, IOC hits,
# caveats, analyst override, honesty footer.
$script:src = Get-Content (Join-Path $PSScriptRoot '..\Ophira.ps1') -Raw

$script:passN = 0
$script:failN = 0
function Check { param([string]$Name, [bool]$Cond)
    if ($Cond) { $script:passN++; Write-Host "  PASS  $Name" -ForegroundColor Green }
    else { $script:failN++; Write-Host "  FAIL  $Name" -ForegroundColor Red }
}

function Get-Fn { param([string]$Name)
    $m = [regex]::Match($script:src, "(?s)function $Name \{.*?\r?\n\}")
    if (-not $m.Success) { throw "function $Name not found" }
    return $m.Value
}

Write-Host '--- v7.0 round 2: markdown case summary (test_v411) ---'

# ---- harness: stubs (house pattern from test_v401) ----
$script:savedText = $null
$script:caseCsv = @{
    'hunt_findings' = @(
        [pscustomobject]@{ Rule = 'Rule high one';  Severity = 'high';   Entity = 'bad1.exe'; Evidence = 'evidence A' },
        [pscustomobject]@{ Rule = 'Rule high two';  Severity = 'high';   Entity = 'bad2.exe'; Evidence = 'evidence B' },
        [pscustomobject]@{ Rule = 'Rule med one';   Severity = 'medium'; Entity = 'med.exe';  Evidence = 'evidence C' },
        [pscustomobject]@{ Rule = 'Rule info one';  Severity = 'info';   Entity = 'inf.exe';  Evidence = 'evidence D' },
        [pscustomobject]@{ Rule = 'Rule low one';   Severity = 'low';    Entity = 'low.exe';  Evidence = 'evidence E' }
    )
    'entry_point' = @(
        [pscustomobject]@{ File = 'invoice.pdf.lnk'; UrlHost = 'evil.example.com'; Story = 'downloaded from evil.example.com; executed' }
    )
    'flash_ioc_hits' = @(
        [pscustomobject]@{ Indicator = 'bad1.exe'; Source = 'known-bad list'; Detail = 'sha256 match' }
    )
}
function Import-CaseCsv { param([string]$Name) if ($script:caseCsv.ContainsKey($Name)) { return @($script:caseCsv[$Name]) }; return @() }

$script:Verdict = [pscustomobject]@{
    Level = 'LIKELY COMPROMISED'; LevelRank = 3; ConfidencePercent = 73; OwnerLine = 'Owner notification recommended.'
    Signals = @(
        [pscustomobject]@{ Signal = 'Live IOC match'; Count = 2; Floor = 3; Weight = 4; Detail = 'bad1.exe' },
        [pscustomobject]@{ Signal = 'Hunt techniques'; Count = 3; Floor = 2; Weight = 2; Detail = '' }
    )
    Caveats = @('Sysmon not running during the window')
    AnalystOverride = ''
    CoverageSourcesCollected = 21; CoverageSourcesTotal = 40
}
$Computer = 'DESKTOP-EX01'
$HostRole = 'Workstation'
$StartTime = Get-Date '2026-11-15 09:00'

Invoke-Expression (Get-Fn 'New-MdSummary')
$md = (New-MdSummary) -join "`n"

# T1: verdict headline with level + confidence + sources
Check "T1a verdict headline present" ($md -match [regex]::Escape('LIKELY COMPROMISED'))
Check "T1b confidence + sources in headline" ($md.Contains('73%') -and $md.Contains('21/40 sources'))
Check "T1c owner line carried" ($md.Contains('Owner notification recommended.'))

# T2: signals with counts + detail
Check 'T2a strong signal row with count' ($md -match [regex]::Escape('Live IOC match') -and $md -match [regex]::Escape('x2'))
Check 'T2b notable signal present' ($md.Contains('Hunt techniques'))

# T3: findings table high+medium, info/low excluded
Check 'T3a high finding rows' ($md.Contains('Rule high one') -and $md.Contains('Rule high two'))
Check 'T3b medium finding row' ($md.Contains('Rule med one'))
Check 'T3c info/low findings excluded' (-not $md.Contains('Rule info one') -and -not $md.Contains('Rule low one'))

# T4: entry point row
Check 'T4 entry point file + host' ($md.Contains('invoice.pdf.lnk') -and $md.Contains('evil.example.com'))

# T5: IOC hit row
Check 'T5 ioc hit row' ($md.Contains('known-bad list') -and $md.Contains('sha256 match'))

# T6: caveat carried
Check 'T6 caveat line' ($md.Contains('Sysmon not running'))

# T7: honesty footer
Check 'T7 honesty footer' ($md -match 'review.*report\.html|automated')

# T8: no-verdict case stays honest, no crash
$script:Verdict = $null
$md2 = (New-MdSummary) -join "`n"
Check 'T8 no-verdict honest line' ($md2 -match 'verdict engine did not run')

# T9: analyst override note appears when set
$script:Verdict = [pscustomobject]@{
    Level = 'CLEAN'; LevelRank = 1; ConfidencePercent = 55; OwnerLine = ''
    Signals = @(); Caveats = @(); AnalystOverride = 'verdict set to CLEAN by annotations.json (analyst confirmed legit)'; CoverageSourcesCollected = 10; CoverageSourcesTotal = 40
}
$script:caseCsv = @{}
$md3 = (New-MdSummary) -join "`n"
Check 'T9 override note rendered' ($md3.Contains('ANALYST OVERRIDE') -and $md3.Contains('annotations.json'))

# T10: empty case - findings section honest, no crash
$script:Verdict = $script:Verdict.PSObject.Copy()
$script:Verdict.AnalystOverride = ''
$md4 = (New-MdSummary) -join "`n"
Check 'T10 empty findings honest' ($md4 -match 'no (hunt )?findings|none')

# ---- wiring pins ----
Check 'P1 regen step registered' ($script:src.Contains("& `$rgStep 'md summary' 'New-MdSummary'"))
Check 'P2 writes case_summary.md' ($script:src.Contains("'case_summary.md'"))
$ixCd = $script:src.IndexOf("& `$rgStep 'case draft'")
$ixMd = $script:src.IndexOf("& `$rgStep 'md summary'")
Check 'P3 step ordered after case draft' ($ixMd -gt $ixCd -and $ixCd -gt 0)

Write-Host ''
if ($failN -eq 0) { Write-Host "test_v411: ALL PASS ($passN)" -ForegroundColor Green } else { Write-Host "test_v411: $passN passed, $failN FAILED" -ForegroundColor Red; exit 1 }
