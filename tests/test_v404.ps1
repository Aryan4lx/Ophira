# Test v7.0 expansion: fleet-over-time trend (sweep-vs-sweep diff)
# House harness: extract New-FleetTrend, feed synthetic prev/current fleet rows,
# assert on emitted trend rows; then pin the Analyze wiring order.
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

Invoke-Expression (Get-Fn 'New-FleetTrend')

function MkHost { param([string]$Name, [int]$Rank, [string]$Verdict)
    [pscustomobject]@{ Host = $Name; VerdictRank = $Rank; Verdict = $Verdict }
}
function Camp { param([string]$Id, [string]$Hosts)
    [pscustomobject]@{ Campaign = $Id; Hosts = $Hosts }
}
function Find { param([string]$HostName, [string]$Type, [string]$Detail)
    [pscustomobject]@{ Host = $HostName; Type = $Type; Detail = $Detail }
}
function C { param([string]$Indicator, [string]$Hosts, [int]$Count)
    [pscustomobject]@{ Indicator = $Indicator; Hosts = $Hosts; HostCount = $Count }
}

# ---- T1: first sweep (no previous baseline) -> no trend rows ----
$r = @(New-FleetTrend -PrevHosts @() -PrevFindings @() -PrevCampaigns @() -CurrHosts @(MkHost 'PC-01' 2 'SUSPICIOUS') -CurrCampaigns @() -CurrCross @())
Check "T1: first sweep -> no trend rows (honest empty)" ($r.Count -eq 0)

# ---- T2: verdict escalation + de-escalation ----
$r = @(New-FleetTrend -PrevHosts @(MkHost 'PC-01' 2 'SUSPICIOUS (50%)'), (MkHost 'PC-02' 3 'LIKELY COMPROMISED (74%)') -PrevFindings @() -PrevCampaigns @() `
    -CurrHosts @(MkHost 'PC-01' 3 'LIKELY COMPROMISED (70%)'), (MkHost 'PC-02' 2 'SUSPICIOUS (40%)') -CurrCampaigns @() -CurrCross @())
Check "T2: escalation detected (SUSPICIOUS -> LIKELY)" ((@($r | Where-Object { $_.Change -eq 'Escalated' -and $_.About -eq 'PC-01' })).Count -eq 1)
Check "T2: escalation detail carries old -> new" ((@($r | Where-Object { $_.Change -eq 'Escalated' })[0].Detail) -match 'SUSPICIOUS.*->.*LIKELY')
Check "T2: de-escalation detected (LIKELY -> SUSPICIOUS)" ((@($r | Where-Object { $_.Change -eq 'De-escalated' -and $_.About -eq 'PC-02' })).Count -eq 1)

$r | ForEach-Object { Write-Host ('[{0}] about=[{1}] detail=[{2}]' -f $_.Change, $_.About, $_.Detail) }
# ---- T3: stable verdict -> no row; legacy rank (0/-1) never compares ----
$r = @(New-FleetTrend -PrevHosts @(MkHost 'PC-01' 2 'SUSPICIOUS (50%)'), (MkHost 'PC-LEG' 0 '') -PrevFindings @() -PrevCampaigns @() `
    -CurrHosts @(MkHost 'PC-01' 2 'SUSPICIOUS (48%)'), (MkHost 'PC-LEG' -1 '') -CurrCampaigns @() -CurrCross @())
Check "T3: unchanged verdict -> no trend rows at all" ($r.Count -eq 0)

# ---- T4: roster changes (new + missing hosts) ----
$r = @(New-FleetTrend -PrevHosts @(MkHost 'PC-OLD' 1 'NO EVIDENCE (30%)') -PrevFindings @() -PrevCampaigns @() `
    -CurrHosts @(MkHost 'PC-NEW' 1 'NO EVIDENCE (25%)') -CurrCampaigns @() -CurrCross @())
Check "T4: new host row" ((@($r | Where-Object { $_.Change -eq 'NewHost' -and $_.About -eq 'PC-NEW' })).Count -eq 1)
Check "T4: missing host row carries last verdict" ((@($r | Where-Object { $_.Change -eq 'MissingHost' })[0].Detail) -match 'NO EVIDENCE')

# ---- T5: new shared indicator vs already-shared indicator ----
$prevF = @(Find 'PC-01' 'FileHash' 'abc123 evil.exe')
$prevF += (Find 'PC-02' 'FileHash' 'def456 known.exe')
$prevF += (Find 'PC-03' 'FileHash' 'def456 known.exe')
$r = @(New-FleetTrend -PrevHosts @(MkHost 'PC-01' 1 'x'), (MkHost 'PC-02' 1 'x'), (MkHost 'PC-03' 1 'x') -PrevFindings $prevF -PrevCampaigns @() `
    -CurrHosts @(MkHost 'PC-01' 1 'x'), (MkHost 'PC-02' 1 'x') `
    -CurrCampaigns @() -CurrCross @(C 'abc123' 'PC-01, PC-02' 2))
Check "T5: indicator newly shared on 2 hosts -> NewSharedIndicator" ((@($r | Where-Object { $_.Change -eq 'NewSharedIndicator' -and $_.About -eq 'abc123' })).Count -eq 1)
Check "T5: already-shared indicator (def456 on PC-02/PC-03) -> no row" ((@($r | Where-Object { $_.About -eq 'def456' })).Count -eq 0)

# ---- T6: campaign growth by host-set overlap (ids are unstable, overlap decides) ----
$r = @(New-FleetTrend -PrevHosts @(MkHost 'A' 1 'x'), (MkHost 'B' 1 'x'), (MkHost 'C' 1 'x') -PrevFindings @() -PrevCampaigns @(Camp 'C1' 'A, B') `
    -CurrHosts @(MkHost 'A' 1 'x'), (MkHost 'B' 1 'x'), (MkHost 'C' 1 'x') -CurrCampaigns @(Camp 'C1' 'A, B, C') -CurrCross @())
$grow = @($r | Where-Object { $_.Change -eq 'CampaignGrown' })
Check "T6: campaign grew 2 -> 3 hosts -> CampaignGrown" ($grow.Count -eq 1)
Check "T6: growth detail names the new member" (($grow[0].Detail) -match 'new member')

# ---- T7: brand-new cluster + ended cluster ----
$r = @(New-FleetTrend -PrevHosts @(MkHost 'D' 1 'x'), (MkHost 'E' 1 'x') -PrevFindings @() -PrevCampaigns @(Camp 'C2' 'D, E') `
    -CurrHosts @(MkHost 'X' 1 'x'), (MkHost 'Y' 1 'x') -CurrCampaigns @(Camp 'C1' 'X, Y') -CurrCross @())
Check "T7: current cluster with no overlap -> NewCampaign" ((@($r | Where-Object { $_.Change -eq 'NewCampaign' })).Count -eq 1)
Check "T7: previous cluster unmatched -> CampaignEnded" ((@($r | Where-Object { $_.Change -eq 'CampaignEnded' -and $_.About -eq 'C2' })).Count -eq 1)

# ---- T8: same size, different members -> CampaignChanged (not Grown) ----
$r = @(New-FleetTrend -PrevHosts @(MkHost 'A' 1 'x'), (MkHost 'B' 1 'x'), (MkHost 'C' 1 'x'), (MkHost 'D' 1 'x') -PrevFindings @() -PrevCampaigns @(Camp 'C1' 'A, B') `
    -CurrHosts @(MkHost 'A' 1 'x'), (MkHost 'B' 1 'x'), (MkHost 'C' 1 'x'), (MkHost 'D' 1 'x') -CurrCampaigns @(Camp 'C1' 'A, C') -CurrCross @())
Check "T8: same-size different-members -> CampaignChanged" ((@($r | Where-Object { $_.Change -eq 'CampaignChanged' })).Count -eq 1)
Check "T8: no false CampaignGrown" ((@($r | Where-Object { $_.Change -eq 'CampaignGrown' })).Count -eq 0)

# ---- T9: identical cluster -> silent (no churn noise) ----
$r = @(New-FleetTrend -PrevHosts @(MkHost 'A' 1 'x'), (MkHost 'B' 1 'x') -PrevFindings @() -PrevCampaigns @(Camp 'C1' 'A, B') `
    -CurrHosts @(MkHost 'A' 1 'x'), (MkHost 'B' 1 'x') -CurrCampaigns @(Camp 'C1' 'A, B') -CurrCross @())
Check "T9: identical cluster between sweeps -> no rows" ($r.Count -eq 0)

# ---- T10: priority order - escalations and spread first, roster last ----
$r = @(New-FleetTrend -PrevHosts @(MkHost 'PC-01' 2 'SUSPICIOUS (50%)'), (MkHost 'PC-OLD' 1 'x') -PrevFindings @() -PrevCampaigns @() `
    -CurrHosts @(MkHost 'PC-01' 4 'COMPROMISED (90%)'), (MkHost 'PC-NEW' 1 'x') `
    -CurrCampaigns @() -CurrCross @(C 'bad10.0.0.5' 'PC-01, PC-NEW' 2))
Check "T10: first row is the escalation" ($r[0].Change -eq 'Escalated')
Check "T10: second row is the new shared indicator" ($r[1].Change -eq 'NewSharedIndicator')
Check "T10: roster changes sort last" ((($r | Select-Object -Last 2 | ForEach-Object Change) -join ',') -match 'NewHost,MissingHost|MissingHost,NewHost')

# ---- I: Analyze-mode wiring pins ----
$iLoad = $script:src.IndexOf('foreach ($pvName in @(''fleet_hosts.csv''')
$iCampExport = $script:src.IndexOf("'fleet_campaigns.csv') -NoTypeInformation")
$iTrendCall = $script:src.IndexOf('New-FleetTrend -PrevHosts')
$iTrendExport = $script:src.IndexOf("'fleet_trend.csv') -NoTypeInformation")
Check "I1: previous fleet outputs loaded BEFORE the campaigns export overwrites them" ($iLoad -ge 0 -and $iCampExport -ge 0 -and $iLoad -lt $iCampExport)
Check "I2: trend computed and exported (New-FleetTrend call + fleet_trend.csv)" ($iTrendCall -ge 0 -and $iTrendExport -ge 0 -and $iTrendExport -gt $iTrendCall)
$iHtmlTrend = $script:src.IndexOf('Fleet trend (vs previous sweep)')
$iHtmlCamp = $script:src.IndexOf('Campaigns - clustered host groups')
Check "I3: fleet HTML section after the campaigns section" ($iHtmlTrend -ge 0 -and $iHtmlCamp -ge 0 -and $iHtmlTrend -gt $iHtmlCamp)
Check "I4: console line pins the trend output" ($script:src.Contains('FLEET TREND vs previous sweep'))

Write-Host ""
if ($script:failN -gt 0) { Write-Host "test_v404: $($script:passN) passed, $($script:failN) FAILED" -ForegroundColor Red; exit 1 }
Write-Host "test_v404: ALL PASS ($($script:passN) checks)" -ForegroundColor Green


