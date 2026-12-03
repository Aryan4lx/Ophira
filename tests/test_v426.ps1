# test_v426.ps1 - v7.0 FP-calibration + triage strip (real-case noise complaint):
#   the report must OPEN with the few things that matter: a "Work these first" strip
#   inlining the top ranked leads right after the Do-now block, anchored to #leads.
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$src = Get-Content -LiteralPath (Join-Path $repo 'Ophira.ps1') -Raw

$script:failed = 0
function Check([string]$Name, [bool]$Ok) {
    if ($Ok) { Write-Host "  [ok] $Name" }
    else { Write-Host "  [FAIL] $Name" -ForegroundColor Red; $script:failed++ }
}

# ---------- strip wiring ----------
Check "S1: strip header renders inside the verdict section" ($src.Contains("<b>Work these first</b> - top ranked leads"))
Check "S2: strip sits after the Do-now block" ($src.IndexOf("<b>Work these first</b>") -gt $src.IndexOf("<b>Do now:</b>"))
Check "S3: strip anchored to the Leads section" ($src.Contains("full cards: <a href='#leads'>Leads</a>"))
Check "S4: top 5 leads cap" ($src.Contains('$leadTop = @($leads | Select-Object -First 5)'))
Check 'S5: lead badges reuse the crit/med classes from lead Rank' ($src.Contains('$lc = if ("$($ld.Rank)" -eq ''crit'') { ''crit'' } else { ''med'' }'))
Check "S6: strip is silent when no leads exist (empty state stays honest)" ($src.Contains('if ($leadTop.Count -gt 0)'))

# ---------- FP-calibration source pins (the gates the real case demanded) ----------
Check "F1: R92 skips OS-managed re-stamp locations" ($src.Contains('\ProgramData\Microsoft\'))
Check "F2: R92 requires an executable leaf" ($src.Contains("if (`"`$(`$r92r.Name)`" -notmatch '\.(exe|dll|scr|ps1"))
Check "F3: R93 no longer treats .lnk as unsigned-executable evidence" (-not ($src.Contains('hta|scr|lnk)$')))
Check "F4: typed-execution high requires an embedded executable path" ($src.Contains('if ($emb60 -and (Test-IsUserWritablePath $emb60))'))
Check "F5: ShimCache survivor demoted to info" ($src.Contains("'ShimCache scrub survivor' 'info'"))
Check "F6: score-2 chain signal needs 3+ distinct chains" ($src.Contains('$chain2N = if (@($chain2 | Group-Object ChainId).Count -ge 3)'))

if ($script:failed -gt 0) { Write-Host "test_v426: $script:failed FAILED" -ForegroundColor Red; exit 1 }
Write-Host 'test_v426: ALL PASS'
