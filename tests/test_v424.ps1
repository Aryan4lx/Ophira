#Requires -Version 5.0
# test_v424 - v7.0 research batch B hunt rules (RED first, then green):
#   R93 startup-folder unsigned executable at rest (T1547.001, medium)
#   R94 ransom-note mass-drop (T1486, HIGH - floor-3 family)
#   R95 double-extension dropper files (T1036.007, medium)
#   R96 archive creation burst by one non-browser process (T1560.001, medium)
#   R97 Sysmon service stopped and restarted (T1562.001, medium; needs EID 4 collected)
# Plus wiring pins: tactic map, stage map (Collection stage), huntHi whitelist,
# module 4.3 EID 4 collection, FP-notes entries.
#
# Harness pattern (test_v412/test_v423): extract the REAL New-HuntFindings from the script,
# stub the csv layer, feed synthetic rows, assert on the captured findings + trace lines.

$repo = Split-Path -Parent $PSScriptRoot
$src = Get-Content -LiteralPath "$repo\Ophira.ps1" -Raw

function Get-Fn([string]$name) {
    $m = [regex]::Match($script:src, "(?s)function $name \{.*?\r?\n\}")
    if (-not $m.Success) { throw "function $name not found" }
    return $m.Value
}

# ---------- harness ----------
Invoke-Expression (Get-Fn 'Get-InvariantDate')
Invoke-Expression (Get-Fn 'New-HuntFindings')
$script:saved = @{}
$script:logs = New-Object System.Collections.Generic.List[string]
$script:Verbosity = 2
function Save-Rows { param([string]$Name, [object]$Rows) $null = $Name; $script:saved[$Name] = @($Rows) }
function Write-CaseLog { param([string]$Message, [string]$Color = 'Gray') $null = $Color; $script:logs.Add($Message) }
function Get-KnownBadRegexes { @('(?i)mimikatz') }
function Test-IsUserWritablePath { param([string]$p) $null = $p; $true }

$T = '2026-11-15'
$script:caseCsv = @{
    'autoruns_startup_folders' = @(
        [pscustomobject]@{ Folder = 'C:\Users\jsmith\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'; File = 'update.exe'; Created = "$T 09:00:00"; SigStatus = 'NotSigned'; Signer = '' }
        [pscustomobject]@{ Folder = 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup'; File = 'OneDriveStub.exe'; Created = "$T 09:01:00"; SigStatus = 'Valid'; Signer = 'Microsoft Corporation' }
        [pscustomobject]@{ Folder = 'C:\Users\jsmith\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'; File = 'notes.txt'; Created = "$T 09:02:00"; SigStatus = ''; Signer = '' }
        [pscustomobject]@{ Folder = 'C:\Users\jsmith\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'; File = 'GlazeWM.lnk'; Created = "$T 09:03:00"; SigStatus = ''; Signer = '' }
    )
    'sysmon_file_create' = @(
        [pscustomobject]@{ Time = "$T 10:00:00"; Image = 'C:\Windows\Temp\drop.exe'; TargetFilename = 'C:\Users\jsmith\Documents\README_RESTORE.txt'; CreationUtcTime = "$T 10:00:00" }
        [pscustomobject]@{ Time = "$T 10:00:05"; Image = 'C:\Windows\Temp\drop.exe'; TargetFilename = 'C:\Users\jsmith\Pictures\README_RESTORE.txt'; CreationUtcTime = "$T 10:00:05" }
        [pscustomobject]@{ Time = "$T 10:00:10"; Image = 'C:\Windows\Temp\drop.exe'; TargetFilename = 'C:\Users\jsmith\Music\README_RESTORE.txt'; CreationUtcTime = "$T 10:00:10" }
        [pscustomobject]@{ Time = "$T 10:00:15"; Image = 'C:\Windows\Temp\drop.exe'; TargetFilename = 'C:\Users\jsmith\Videos\README_RESTORE.txt'; CreationUtcTime = "$T 10:00:15" }
        [pscustomobject]@{ Time = "$T 10:00:20"; Image = 'C:\Windows\Temp\drop.exe'; TargetFilename = 'C:\Users\Public\README_RESTORE.txt'; CreationUtcTime = "$T 10:00:20" }
        [pscustomobject]@{ Time = "$T 10:01:00"; Image = 'C:\Windows\System32\msiexec.exe'; TargetFilename = 'C:\Program Files\App\readme.txt'; CreationUtcTime = "$T 10:01:00" }
        [pscustomobject]@{ Time = "$T 10:02:00"; Image = 'C:\Windows\Temp\drop.exe'; TargetFilename = 'C:\Users\jsmith\Downloads\invoice.pdf.exe'; CreationUtcTime = "$T 10:02:00" }
        [pscustomobject]@{ Time = "$T 10:02:10"; Image = 'C:\Windows\Temp\drop.exe'; TargetFilename = 'C:\Users\jsmith\Downloads\report.docx.scr'; CreationUtcTime = "$T 10:02:10" }
        [pscustomobject]@{ Time = "$T 10:02:20"; Image = 'C:\Windows\Temp\drop.exe'; TargetFilename = 'C:\Users\jsmith\Downloads\photo.jpg'; CreationUtcTime = "$T 10:02:20" }
        [pscustomobject]@{ Time = "$T 10:03:00"; Image = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; TargetFilename = 'C:\Users\jsmith\Documents\proj.zip'; CreationUtcTime = "$T 10:03:00" }
        [pscustomobject]@{ Time = "$T 10:03:30"; Image = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; TargetFilename = 'C:\Users\jsmith\Documents\fin.zip'; CreationUtcTime = "$T 10:03:30" }
        [pscustomobject]@{ Time = "$T 10:04:00"; Image = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; TargetFilename = 'C:\Users\jsmith\Documents\hr.zip'; CreationUtcTime = "$T 10:04:00" }
        [pscustomobject]@{ Time = "$T 10:05:00"; Image = 'C:\Program Files\Mozilla Firefox\firefox.exe'; TargetFilename = 'C:\Users\jsmith\Downloads\tool.zip'; CreationUtcTime = "$T 10:05:00" }
        [pscustomobject]@{ Time = "$T 10:06:00"; Image = 'C:\Windows\System32\cmd.exe'; TargetFilename = 'C:\Windows\Temp\cache.zip'; CreationUtcTime = "$T 10:06:00" }
    )
    'sysmon_events' = @(
        [pscustomobject]@{ TimeCreated = "$T 11:00:00"; Id = 4; Provider = 'Microsoft-Windows-Sysmon'; Level = 'Information'; Message = 'Sysmon service state changed to Stopped.' }
        [pscustomobject]@{ TimeCreated = "$T 11:05:00"; Id = 4; Provider = 'Microsoft-Windows-Sysmon'; Level = 'Information'; Message = 'Sysmon service state changed to Started.' }
    )
}
function Import-CaseCsv { param([string]$Name) if ($script:caseCsv.ContainsKey($Name)) { return @($script:caseCsv[$Name]) }; return @() }

function Invoke-Hunt {
    $script:saved = @{}
    $script:logs = New-Object System.Collections.Generic.List[string]
    New-HuntFindings | Out-Null
    return @($script:saved['hunt_findings'])
}

function Check([string]$Name, [bool]$Ok) {
    if ($Ok) { Write-Host "  [ok] $Name" }
    else { Write-Host "  [FAIL] $Name" -ForegroundColor Red; $script:failed++ }
}
$script:failed = 0

# ---------- R93: startup folder ----------
$r93 = @(Invoke-Hunt | Where-Object { $_.Rule -eq 'Unsigned executable in a startup folder' })
Check "R93-1: unsigned startup executable fires medium" (($r93.Count -eq 1) -and ($r93[0].Severity -eq 'medium') -and ($r93[0].Entity -eq 'update.exe') -and ($r93[0].Attck -eq 'T1547.001'))
Check "R93-2: signed updater and non-executable stay silent" (-not (@(Invoke-Hunt | Where-Object { $_.Entity -in @('OneDriveStub.exe', 'notes.txt') }).Count))
Check "R93-3: unsigned .lnk stays silent (shortcuts are never signed - everything would fire)" (-not (@(Invoke-Hunt | Where-Object { $_.Entity -eq 'GlazeWM.lnk' }).Count))

# ---------- R94: ransom notes ----------
$h94 = @(Invoke-Hunt | Where-Object { $_.Rule -eq 'Ransom note mass-drop' })
Check "R94-1: 5-location note drop fires HIGH" (($h94.Count -ge 1) -and ($h94[0].Severity -eq 'high') -and ("$($h94[0].Evidence)" -match '5 location'))
Check "R94-2: single installer readme stays silent" (@(Invoke-Hunt | Where-Object { $_.Rule -eq 'Ransom note mass-drop' -and "$($_.Evidence)" -match 'msiexec' }).Count -eq 0)

# ---------- R95: double extensions ----------
$r95 = @(Invoke-Hunt | Where-Object { $_.Rule -eq 'Double-extension dropper file' })
Check "R95-1: invoice.pdf.exe + report.docx.scr fire medium" (($r95.Count -eq 2) -and ($r95[0].Severity -eq 'medium') -and ($r95[0].Attck -eq 'T1036.007'))
Check "R95-2: plain file stays silent" (-not (@($r95 | Where-Object { $_.Entity -eq 'photo.jpg' }).Count))

# ---------- R96: archive staging ----------
$r96 = @(Invoke-Hunt | Where-Object { $_.Rule -eq 'Archive creation burst by one process' })
Check "R96-1: 3-archive burst by powershell fires medium" (($r96.Count -eq 1) -and ($r96[0].Entity -eq 'powershell.exe') -and ($r96[0].Attck -eq 'T1560.001'))
Check "R96-2: browser download and Windows-dir archives stay silent" (-not (@($r96 | Where-Object { $_.Entity -in @('firefox.exe', 'cmd.exe') }).Count))

# ---------- R97: Sysmon stop -> restart ----------
$r97 = @(Invoke-Hunt | Where-Object { $_.Rule -eq 'Sysmon service stopped and restarted' })
Check "R97-1: stop then restart inside 15 min fires medium" (($r97.Count -eq 1) -and ($r97[0].Severity -eq 'medium') -and ($r97[0].Entity -eq 'Sysmon') -and ($r97[0].Attck -eq 'T1562.001'))
Check "R97-2: stop without restart stays silent" (@(Invoke-Hunt | Where-Object { $_.Rule -eq 'Sysmon service stopped and restarted' }).Count -eq 1)

# ---------- traces ----------
$logText = ($script:logs -join "`n")
foreach ($t in @("R93 startup folder autostart", "R94 ransom note mass-drop", "R95 double-extension droppers", "R96 archive staging", "R97 Sysmon service stop-restart")) {
    Check "W: trace '$t' present" ($logText.Contains($t))
}

# ---------- wiring ----------
Check "W: huntHi whitelist carries 'Ransom note mass-drop'" ($src -match 'ADIDNS wildcard\|Internet-origin shortcut launching an interpreter\|[^'']*Ransom note mass-drop')
foreach ($k in @("'T1547\.001'", "'T1036\.007'", "'T1560\.001'", "'T1486'")) {
    Check "W: tactic map has $k" ($src -match "(?m)'T\d{4}(?:\.\d{3})?'\s*=\s*'[^']+'")
}
Check "W: map 'T1547.001' = Persis" ($src.Contains("'T1547.001' = 'Persis'"))
Check "W: map 'T1560.001' = Collect" ($src.Contains("'T1560.001' = 'Collect'"))
Check "W: DefEvade stage Pat covers double-extension" ($src.Contains('|Double-extension'))
Check "W: Impact stage Pat covers ransom note" ($src.Contains('|Ransom note'))
Check "W: Collection stage exists" ($src.Contains("Stage = 'Collection'"))
Check "W: module 4.3 collects Sysmon EID 4" ($src.Contains('@(1, 2, 3, 4, 5, 6,'))
Check "W: FP-notes entries for the new families" (($src.Contains("'Ransom note mass-drop' =")) -and ($src.Contains("'Unsigned executable in a startup folder' =")))

if ($script:failed -gt 0) { Write-Host "test_v424: $script:failed FAILED" -ForegroundColor Red; exit 1 }
Write-Host 'test_v424: ALL PASS'
