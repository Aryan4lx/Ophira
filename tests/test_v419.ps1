# Test 419: fleet-report verdict-drift chart (SVG, per-host rank line across sweeps)
$ErrorActionPreference = 'Stop'
$script:fail = 0; $script:pass = 0
$src = Get-Content (Join-Path $PSScriptRoot '..\Ophira.ps1') -Raw

function Check([string]$name, [bool]$ok) {
    if ($ok) { $script:pass++; Write-Host ("  PASS  {0}" -f $name) -ForegroundColor Green }
    else { $script:fail++; Write-Host ("  FAIL  {0}" -f $name) -ForegroundColor Red }
}

# W1: the drift chart lives in the fleet-report history block, after the history table meta, before lateral chains
$iHist = $src.IndexOf('Verdict history across sweeps')
$iSvg  = $src.IndexOf('<svg', $iHist)
$iLat  = $src.IndexOf('Lateral movement chains', $iHist)
Check "W1: drift chart svg present between history table and lateral section" ($iHist -ge 0 -and $iSvg -gt $iHist -and $iLat -gt $iSvg)

# W2: ranks resolved through a keyed lookup (hashtable), not nested Where-Object in the chart loop
Check "W2: rank lookup hashtable for the chart" ($src -match [regex]::Escape('$rankMap["$($rw.Sweep)|$($rw.Host)"]'))

# W3/W4: polyline per host + single-sweep circles fallback (both inside the chart block)
Check "W3: polyline series per host" ($src.IndexOf('<polyline', $iHist) -gt $iHist -and $src.IndexOf('<polyline', $iHist) -lt $iLat)
Check "W4: single-sweep fallback draws circles" ($src.IndexOf('<circle', $iHist) -gt $iHist -and $src.IndexOf('<circle', $iHist) -lt $iLat)

# W5: honest meta explains the y scale and dashes
Check "W5: chart meta explains the y scale and dashes" ($iSvg -ge 0 -and $src.IndexOf('rank 0 (none) to 4 (critical)', $iHist) -gt $iSvg)

# W6: lines colored by the host's latest known rank (palette map)
Check "W6: line color picked from latest known rank" ($src.IndexOf('$rankColor', $iHist) -gt $iHist -and $src.IndexOf('$rankColor', $iHist) -lt $iLat)

# W7: hosts capped so the chart stays readable
Check "W7: chart host cap" ($src.IndexOf('Select-Object -First 12', $iHist) -gt $iHist -and $src.IndexOf('Select-Object -First 12', $iHist) -lt $iLat)

Write-Host ("RESULT: {0} passed, {1} failed" -f $script:pass, $script:fail)
if ($script:fail -gt 0) { exit 1 }
