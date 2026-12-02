# Test v7.0 round 2: chronological attack-window chart (Get-TimelineBuckets + Activity picture card)
# Pure-logic checks on the bucketing + source pins on the render.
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

Write-Host '--- v7.0 round 2: attack-window chart (test_v410) ---'

Invoke-Expression (Get-Fn 'Get-InvariantDate')
Invoke-Expression (Get-Fn 'Get-TimelineBuckets')

$base = Get-Date '2026-11-29 08:00'

# T1: empty input -> empty buckets
Check 'T1 empty input returns empty array' (@(Get-TimelineBuckets -Times @() -FindingTimes @()).Count -eq 0)

# T2: 50 events across 20h -> 1h buckets, counts sum to 50
$times20h = @(0..49 | ForEach-Object { $base.AddMinutes($_ * 24).ToString('yyyy-MM-dd HH:mm:ss') })
$b2 = Get-TimelineBuckets -Times $times20h -FindingTimes @()
$sum2 = ($b2 | ForEach-Object { $_.Count } | Measure-Object -Sum).Sum
Check 'T2a 20h span uses 1h buckets' (@($b2 | Where-Object { ($_.End - $_.Start).TotalHours -ne 1 }).Count -eq 0)
Check "T2b counts sum to 50 (got $sum2)" ($sum2 -eq 50)
Check 'T2c bucket count plausible (<= 24)' (@($b2).Count -le 24)

# T3: 10-day span -> 6h buckets
$times10d = @(0..30 | ForEach-Object { $base.AddDays($_ / 3.0).ToString('yyyy-MM-dd HH:mm:ss') })
$b3 = Get-TimelineBuckets -Times $times10d -FindingTimes @()
Check 'T3a 10d span uses 6h buckets' (@($b3 | Where-Object { ($_.End - $_.Start).TotalHours -ne 6 }).Count -eq 0)
Check 'T3b 10d span bucket count <= 120' (@($b3).Count -le 120)

# T4: 2-year span -> 7d buckets
$times2y = @(0..40 | ForEach-Object { $base.AddDays($_ * 18).ToString('yyyy-MM-dd HH:mm:ss') })
$b4 = Get-TimelineBuckets -Times $times2y -FindingTimes @()
Check 'T4 2y span uses 7d buckets' (@($b4 | Where-Object { ($_.End - $_.Start).TotalDays -ne 7 }).Count -eq 0)

# T5: findings overlay counts per bucket
$fTimes = @($base.AddMinutes(30).ToString('yyyy-MM-dd HH:mm:ss'), $base.AddMinutes(40).ToString('yyyy-MM-dd HH:mm:ss'), $base.AddHours(12).ToString('yyyy-MM-dd HH:mm:ss'))
$b5 = Get-TimelineBuckets -Times $times20h -FindingTimes $fTimes
$fSum = ($b5 | ForEach-Object { $_.Findings } | Measure-Object -Sum).Sum
$fBuckets = @($b5 | Where-Object { $_.Findings -gt 0 }).Count
Check "T5a findings sum to 3 (got $fSum)" ($fSum -eq 3)
Check "T5b findings land in 2 buckets (got $fBuckets)" ($fBuckets -eq 2)

# T6: garbage / MinValue timestamps dropped silently
$timesGarbage = @($times20h) + @('not-a-date', '', '2026-13-45 99:99:99')
$b6 = Get-TimelineBuckets -Times $timesGarbage -FindingTimes @()
$sum6 = ($b6 | ForEach-Object { $_.Count } | Measure-Object -Sum).Sum
Check "T6 garbage timestamps ignored (sum $sum6)" ($sum6 -eq 50)

# T7: leading/trailing empty buckets trimmed (2 events exactly 10d apart)
$timesSparse = @($base.ToString('yyyy-MM-dd HH:mm:ss'), $base.AddDays(10).ToString('yyyy-MM-dd HH:mm:ss'))
$b7 = Get-TimelineBuckets -Times $timesSparse -FindingTimes @()
Check "T7a sparse span trims dead edges (buckets $($b7.Count))" (@($b7).Count -le 41)
Check 'T7b first and last buckets carry events' (@($b7[0].Count, $b7[$b7.Count - 1].Count | Where-Object { $_ -ge 1 }).Count -eq 2)

# ================= render pins =================
$ix = $script:src.IndexOf('Attack window (chronological)')
Check 'P1 chronological card title exists in Activity picture' ($ix -gt $script:src.IndexOf("name='activity'"))
Check 'P2 card driven by Get-TimelineBuckets with harness guard' ($script:src.Contains('Get-Command Get-TimelineBuckets -ErrorAction SilentlyContinue'))
Check 'P3 renders inline SVG bars' ($script:src.IndexOf('<svg', $ix - 2000, [Math]::Min(5000, $script:src.Length - $ix + 2000)) -gt 0)
Check 'P4 buckets carry per-bar hover titles' ($script:src.Contains('$tlTitle'))
Check 'P5 finding buckets visually distinct (bad color)' ($script:src.Contains('$tlHi'))

Write-Host ''
if ($failN -eq 0) { Write-Host "test_v410: ALL PASS ($passN)" -ForegroundColor Green } else { Write-Host "test_v410: $passN passed, $failN FAILED" -ForegroundColor Red; exit 1 }
