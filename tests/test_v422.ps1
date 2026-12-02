# test_v422.ps1 - v7.0 payload-story nav + section promotion:
#   N1 'Payload arrival & execution evidence' is its own always-rendered h2 (anchor 'payload'),
#       placed between the hunt section and logons - the four payload-story blocks (browser IOC
#       hits, entry-point story, PE inspection, decoded PowerShell) move out of 'Host snapshot'
#   N2 nav registers the section (Findings group, after hunt) and pre-existing-but-unlisted
#       'pscmds' (Recovered commands) between sigma and hunt
#   N3 snapshot nav count no longer carries the moved rows; the new payload count does
#   N4 honest empty state when all four sources are empty (nav link never dead)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$src = Get-Content -LiteralPath (Join-Path $repo 'Ophira.ps1') -Raw

function Check { param([string]$Name, [bool]$Ok) if ($Ok) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:bad++ } }
$script:bad = 0

# ---- N1: the payload section exists, is anchored, sits in document order ----
Check "N1: payload h2 anchor present" ($src.Contains("<a name='payload'></a><h2>Payload arrival &amp; execution evidence</h2>") -or $src.Contains("<a name='payload'></a><h2>Payload arrival & execution evidence</h2>"))
$iHunt = $src.IndexOf("<a name='hunt'></a>")
$iPay = $src.IndexOf("<a name='payload'></a>")
$iLog = $src.IndexOf("<a name='logons'></a>")
Check "N1: payload h2 anchor present" ($iPay -ge 0)
Check "N1: payload section renders after hunt, before logons" ($iHunt -ge 0 -and $iPay -gt $iHunt -and $iLog -gt $iPay)
if ($iPay -lt 0) { $iPay = $src.Length }; if ($iLog -lt 0) { $iLog = $src.Length }; if ($iLog -lt $iPay) { $iLog = $src.Length }

# ---- N1b: the four blocks physically live inside the payload section ----
$payRegion = $src.Substring($iPay, $iLog - $iPay)
Check "N1b: browser IOC hits block inside the payload section" ($payRegion.Contains('Browser history IOC hits'))
Check "N1b: entry-point block inside the payload section" ($payRegion.Contains('Entry point (how the payload arrived)'))
Check "N1b: binary-inspection block inside the payload section" ($payRegion.Contains('Binary inspection (PE headers'))
Check "N1b: decoded-payloads block inside the payload section" ($payRegion.Contains('Decoded PowerShell payloads'))
$iSnap = $src.IndexOf("<a name='snapshot'></a>")
$snapRegion = $src.Substring($iSnap, [Math]::Max(0, $src.IndexOf("<a name='posture'></a>") - $iSnap))
Check "N1c: snapshot section no longer hosts the moved blocks" (-not $snapRegion.Contains('Entry point (how the payload arrived)') -and -not $snapRegion.Contains('Binary inspection (PE headers'))
Check "N1d: moved blocks track \$payAny, not \$snapAny" ($payRegion.Contains('$payAny = $true') -and -not $payRegion.Contains('$snapAny'))

# ---- N2: nav registration (Findings group order) ----
$ng = [regex]::Match($src, '(?s)\$navGroups = \[ordered\]@\{.*?\r?\n    \}').Groups[0].Value
$fLine = [regex]::Match($ng, '''Findings'' = @\(([^)]+)\)').Groups[1].Value
$fKeys = @($fLine -split ',' | ForEach-Object { $_.Trim().Trim("'") })
Check "N2: Findings group carries pscmds between sigma and hunt" (($fKeys.IndexOf('sigma') -lt $fKeys.IndexOf('pscmds')) -and ($fKeys.IndexOf('pscmds') -lt $fKeys.IndexOf('hunt')))
Check "N2: Findings group carries payload after hunt" ($fKeys.IndexOf('hunt') -lt $fKeys.IndexOf('payload'))
Check "N2: pscmds nav label present" ($src -match "(?m)pscmds = 'Recovered commands'")
Check "N2: payload nav label present" ($src -match "(?m)payload = 'Payload story'")

# ---- N3: counts moved off snapshot onto payload ----
$cLine = [regex]::Match($src, "(?m)^\s*payload = [^\r\n]+").Value
Check "N3: payload nav count sums the four row sets" (($cLine -match '\$browserIocR\.Count') -and ($cLine -match '\$epR\.Count') -and ($cLine -match '\$peR\.Count') -and ($cLine -match '\$psDecR\.Count'))
$snapLine = [regex]::Match($src, '(?m)^\s*snapshot = [^\r\n]+').Value
Check "N3: snapshot nav count no longer carries the moved rows" (-not ($snapLine -match '\$epR\.Count') -and -not ($snapLine -match '\$peR\.Count') -and -not ($snapLine -match '\$psDecR\.Count') -and -not ($snapLine -match '\$browserIocR\.Count'))
Check "N3: pscmds nav count wired" ([regex]::Match($src, '(?m)^\s*pscmds = \$psCmds\.Count').Success)

# ---- N4: honest empty state ----
Check "N4: empty-state meta explains an empty payload section" ($payRegion -match 'if \(-not \$payAny\)')

if ($script:bad -eq 0) { Write-Host "test_v422: ALL PASS (15)" -ForegroundColor Green; exit 0 }
Write-Host "test_v422: $($script:bad) FAILED" -ForegroundColor Red; exit 1
