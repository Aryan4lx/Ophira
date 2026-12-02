# Test 418: R87 - bulk egress coincident with USB device activity (SRUM hourly x USBSTOR LastWrite)
# Exfil-over-physical-medium candidate: bulk upload in the 24h before a USB device's last
# activity. Medium on purpose (correlation, not causation), safe uploaders excluded.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$script:fail = 0; $script:pass = 0
$script:src = Get-Content (Join-Path $PSScriptRoot '..\Ophira.ps1') -Raw

function Get-Fn([string]$name) {
    $m = [regex]::Match($script:src, "(?s)function $name \{.*?\r?\n\}")
    if (-not $m.Success) { throw "function $name not found" }
    return $m.Value
}
function Check([string]$name, [bool]$ok) {
    if ($ok) { $script:pass++; Write-Host ("  PASS  {0}" -f $name) -ForegroundColor Green }
    else { $script:fail++; Write-Host ("  FAIL  {0}" -f $name) -ForegroundColor Red }
}

# ---- harness: stubs + hunt extraction (v412 pattern) ----
$script:caseCsv = @{}
$script:saved = @{}
$script:logs = New-Object System.Collections.Generic.List[string]
$script:Verbosity = 2
function Save-Rows { param([string]$Name, [object]$Rows) $null = $Name; $script:saved[$Name] = $Rows }
function Write-CaseLog { param([string]$Message, [string]$Color = 'Gray') $null = $Color; $script:logs.Add($Message) }
function Import-CaseCsv { param([string]$Name) if (-not $script:caseCsv.ContainsKey($Name)) { return @() }
    $v = $script:caseCsv[$Name]
    if ($v -is [System.Collections.Generic.List[object]]) { return $v.ToArray() } # @($genericList) throws 'Argument types do not match' on PS 5.1
    return @($v) }
function Test-CaseCsv { param([string]$Name) $script:caseCsv.ContainsKey($Name) }
function Get-KnownBadRegexes { return @() }
function Test-IsUserWritablePath { param([string]$Path) $null = $Path; return $Path -match 'Users\\' }
Invoke-Expression (Get-Fn 'Get-InvariantDate')
Invoke-Expression (Get-Fn 'New-HuntFindings')

function Reset-Fixtures {
    $script:caseCsv = @{}
    $script:saved = @{}
    $script:logs.Clear()
}

# fixture: 3 days of hourly baseline (10 MB/h) + a 1 GB spike in [T-20h, T] + T +1h
$T = [datetime]::new(2026, 12, 1, 18, 0, 0)
function Add-SrumRow([datetime]$ts, [string]$app, [long]$sent, [string]$user = 'jsmith') {
    if (-not $script:caseCsv.ContainsKey('srum_usage')) { $script:caseCsv['srum_usage'] = New-Object System.Collections.Generic.List[object] }
    $script:caseCsv['srum_usage'].Add([pscustomobject]@{ Application = $app; User = $user; Timestamp = $ts.ToString('yyyy-MM-dd HH:mm:ss'); BytesSent = $sent; BytesReceived = 1000000 })
}
foreach ($h in -72..-1) {
    $ts = $T.AddHours($h)
    Add-SrumRow $ts 'C:\Windows\System32\svchost.exe' 5000000 'SYSTEM'
    if ($h -le -2 -and $h -ge -20) { Add-SrumRow $ts 'C:\Users\jsmith\agent.exe' 40000000 } # 40MB x 19h ~ 760MB
    else { Add-SrumRow $ts 'C:\Users\jsmith\agent.exe' 10000000 }
}
$script:caseCsv['usb_devices'] = @(
    [pscustomobject]@{ DeviceKey = 'Disk&Ven_Kingston&Prod_DataTraveler'; FriendlyName = 'Kingston DataTraveler'; Serial = 'AA010203'; LastWrite = $T.ToString('yyyy-MM-dd HH:mm:ss') }
)

Write-Host ""
Write-Host "== R87: bulk egress coincident with USB activity ==" -ForegroundColor Cyan
$fired = @()
try {
    New-HuntFindings | Out-Null
    $all = @($script:saved['hunt_findings'])
    $fired = @($all | Where-Object { "$($_.Rule)" -match 'USB' })
} catch { Check 'R87 harness ran' $false; Write-Host "  harness error: $($_.Exception.Message)" -ForegroundColor Red }

Check 'R87-1 fires on bulk egress before USB activity' ($fired.Count -ge 1)
$r87 = @($fired | Where-Object { "$($_.Rule)" -eq 'Bulk egress coincident with USB device activity' })[0]
Check 'R87-2 rule name exact, severity medium' ($null -ne $r87 -and "$($r87.Severity)" -eq 'medium')
Check 'R87-3 ATT&CK T1052' ($(if ($r87) { "$($r87.Attck)" } else { '' }) -eq 'T1052')
Check 'R87-4 entity names the device' ($(if ($r87) { "$($r87.Entity)" } else { '' }) -match 'kingston')
Check 'R87-5 evidence carries MB numbers' ($(if ($r87) { "$($r87.Evidence)" } else { '' }) -match 'MB')
$trace87 = @($script:logs | Where-Object { $_ -match 'R87' })
Check 'R87-6 trace line written' ($trace87.Count -ge 1)

# R87-7: safe uploaders (onedrive) excluded - USB lastwrite inside a sync-only spike -> silent
Reset-Fixtures
foreach ($h in -72..-1) {
    $ts = $T.AddHours($h)
    Add-SrumRow $ts 'C:\Windows\System32\svchost.exe' 5000000 'SYSTEM'
    Add-SrumRow $ts 'C:\Users\jsmith\OneDrive.exe' 80000000 # 80MB/h - bulk but safe
}
$script:caseCsv['usb_devices'] = @(
    [pscustomobject]@{ DeviceKey = 'Disk&Ven_SanDisk'; FriendlyName = 'SanDisk Ultra'; Serial = 'BB9988'; LastWrite = $T.ToString('yyyy-MM-dd HH:mm:ss') }
)
$fired7 = @()
try { New-HuntFindings | Out-Null; $fired7 = @(@($script:saved['hunt_findings']) | Where-Object { "$($_.Rule)" -match 'USB' }) } catch { }
Check 'R87-7 sync-tool bulk egress alone does not fire' ($fired7.Count -eq 0)

# R87-8: no USB devices at all -> silent
Reset-Fixtures
foreach ($h in -72..-1) {
    $ts = $T.AddHours($h)
    Add-SrumRow $ts 'C:\Users\jsmith\agent.exe' 40000000
}
$fired8 = @()
try { New-HuntFindings | Out-Null; $fired8 = @(@($script:saved['hunt_findings']) | Where-Object { "$($_.Rule)" -match 'USB' }) } catch { }
Check 'R87-8 no usb_devices rows -> silent' ($fired8.Count -eq 0)

# R87-9: no srum_usage -> silent
Reset-Fixtures
$script:caseCsv['usb_devices'] = @(
    [pscustomobject]@{ DeviceKey = 'Disk&Ven_Kingston&Prod_DataTraveler'; FriendlyName = 'Kingston DataTraveler'; Serial = 'AA010203'; LastWrite = $T.ToString('yyyy-MM-dd HH:mm:ss') }
)
$fired9 = @()
try { New-HuntFindings | Out-Null; $fired9 = @(@($script:saved['hunt_findings']) | Where-Object { "$($_.Rule)" -match 'USB' }) } catch { }
Check 'R87-9 no srum_usage rows -> silent' ($fired9.Count -eq 0)

Write-Host ""
Write-Host "== wiring ==" -ForegroundColor Cyan
Check 'W1 R87 placed after the R86 trace' (($script:src.IndexOf("trace 'R86'")) -lt ($script:src.IndexOf("'Bulk egress coincident with USB device activity'", $script:src.IndexOf("trace 'R86'"))))
Check 'W2 tactic map has T1052' ($script:src -match "'T1052'\s*=")
Check 'W3 stage map has Exfiltration row with USB pat' ($script:src -match "(?s)Stage = 'Exfiltration';\s+Pat = '[^']*USB")
Check 'W4 R87 excluded from verdict signal whitelist (medium stays medium)' ($null -eq ($script:src | Select-String -SimpleMatch 'USB device activity|' -AllMatches).Matches -or $script:src -notmatch 'Bulk egress coincident with USB device activity\|')

Write-Host ""
Write-Host ("test_v418: {0} passed, {1} failed" -f $script:pass, $script:fail) -ForegroundColor $(if ($script:fail) { 'Red' } else { 'Green' })
$code = 0; if ($script:fail) { $code = 1 }
exit $code
