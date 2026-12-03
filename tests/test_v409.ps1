# Test v7.0 feature 4b: attack-chain posture section (Get-AttackStageMap + report render)
# Drift guard: every hunt rule name inventoried from the source must map to >= 1 stage,
# same pattern as the tactic-map guard in test_v71.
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

Write-Host '--- v7.0 feature 4b: attack-chain posture (test_v409) ---'

# ================= stage map =================
$mapOk = $true
$stages = @()
try {
    Invoke-Expression (Get-Fn 'Get-AttackStageMap')
    $stages = Get-AttackStageMap
} catch { $mapOk = $false; Write-Host "  map threw: $($_.Exception.Message)" -ForegroundColor Red }
Check 'A1 Get-AttackStageMap exists with 12 ordered stages' ($mapOk -and @($stages).Count -eq 12)
$expected = @('Initial access', 'Execution', 'Persistence', 'Privilege escalation', 'Defense evasion', 'Credential access', 'Discovery', 'Lateral movement', 'Collection', 'Command and control', 'Exfiltration', 'Impact')
Check 'A2 stage names and order' (@($stages | ForEach-Object { $_.Stage }) -join '|' -eq ($expected -join '|'))
Check 'A3 stage regexes all non-empty' (@($stages | Where-Object { -not "$($_.Pat)" }).Count -eq 0)

# ================= drift guard: all 95 rule names covered =================
$pat = '\$find ''(?<n>[^'']+)'''
$ruleNames = @()
foreach ($mm in ([regex]::Matches($script:src, $pat))) { $ruleNames += $mm.Groups['n'].Value }
$ruleNames = $ruleNames | Sort-Object -Unique
Check "B1 rule inventory extracted (>= 90 names, got $($ruleNames.Count))" ($ruleNames.Count -ge 90)
$uncovered = @($ruleNames | Where-Object {
    $rn = $_
    $hit = $false
    foreach ($s in $stages) { if ($rn -match $s.Pat) { $hit = $true; break } }
    -not $hit
})
Check 'B2 every rule name maps to at least one stage (drift guard)' (@($uncovered).Count -eq 0)
if ($uncovered.Count -gt 0) { Write-Host "  uncovered: $($uncovered -join ' | ')" -ForegroundColor Yellow }

# ================= report render pins =================
$hdrIx = $script:src.IndexOf('Attack chain coverage (rule posture per stage)')
Check 'C1 posture section header exists in New-HtmlReport' ($hdrIx -gt 0)
Check 'C2 section is driven by Get-AttackStageMap + hunt findings' ($script:src.IndexOf('Get-AttackStageMap', $hdrIx - 2000, [Math]::Min(4000, $script:src.Length - $hdrIx + 2000)) -gt 0 -or $script:src.Contains('$smHits = @($huntRows | Where-Object { "$($_.Rule)" -match $smRow.Pat })'))
Check 'C3 empty stage renders honest checked-nothing-fired' ($script:src.Contains('checked - nothing fired'))
Check 'C4 posture sits inside the hunt section (after the #hunt anchor, before recon sessions)' (($script:src.IndexOf("<a name='hunt'></a>") -lt $hdrIx) -and ($hdrIx -lt $script:src.IndexOf('Recon sessions - clustered')))
Check 'C5 meta explains empty-vs-clean honestly' ($script:src.Contains("an empty stage is 'no findings', not always 'verified clean'"))

Write-Host ''
if ($failN -eq 0) { Write-Host "test_v409: ALL PASS ($passN)" -ForegroundColor Green } else { Write-Host "test_v409: $passN passed, $failN FAILED" -ForegroundColor Red; exit 1 }

