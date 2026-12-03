#Requires -Version 5.0
# test_v425 - v7.0 research batch C hunt rules (RED first, then green):
#   R98 event log cleared via command line (T1070.001, medium - the 1102/104 event path stays the high floor; this attributes WHO ran the clear when event evidence is absent)
#   R99 msbuild proxy-execution of a user-writable project (T1127, medium - inline-task shape)

$repo = Split-Path -Parent $PSScriptRoot
$src = Get-Content -LiteralPath "$repo\Ophira.ps1" -Raw

function Get-Fn([string]$name) {
    $m = [regex]::Match($script:src, "(?s)function $name \{.*?\r?\n\}")
    if (-not $m.Success) { throw "function $name not found" }
    return $m.Value
}

Invoke-Expression (Get-Fn 'Get-InvariantDate')
Invoke-Expression (Get-Fn 'New-HuntFindings')
$script:saved = @{}
$script:logs = New-Object System.Collections.Generic.List[string]
$script:Verbosity = 2
function Save-Rows { param([string]$Name, [object]$Rows) $null = $Name; $script:saved[$Name] = @($Rows) }
function Write-CaseLog { param([string]$Message, [string]$Color = 'Gray') $null = $Color; $script:logs.Add($Message) }
function Get-KnownBadRegexes { @('(?i)mimikatz') }
function Test-IsUserWritablePath { param([string]$p) $null = $p; ($p -match '(?i)temp|users') }

$T = '2026-11-15'
$script:caseCsv = @{
    'security_proc_events' = @(
        [pscustomobject]@{ Time = "$T 12:00:00"; NewProcess = 'wevtutil.exe'; ParentProcess = 'cmd.exe'; CommandLine = 'wevtutil.exe cl Security' }
        [pscustomobject]@{ Time = "$T 12:01:00"; NewProcess = 'msbuild.exe'; ParentProcess = 'cmd.exe'; CommandLine = 'msbuild.exe C:\Users\jsmith\AppData\Local\Temp\evil.csproj /p:Configuration=Release' }
        [pscustomobject]@{ Time = "$T 12:02:00"; NewProcess = 'msbuild.exe'; ParentProcess = 'cmd.exe'; CommandLine = 'msbuild.exe C:\build\svc\app.csproj /p:Configuration=Release' }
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

# ---------- R98 ----------
$r98 = @(Invoke-Hunt | Where-Object { $_.Rule -eq 'Event log cleared via command line' })
Check "R98-1: wevtutil cl Security fires medium" (($r98.Count -eq 1) -and ($r98[0].Severity -eq 'medium') -and ($r98[0].Entity -eq 'wevtutil.exe') -and ($r98[0].Attck -eq 'T1070.001'))
Check "R98-2: non-clear wevtutil actions stay silent" (@(Invoke-Hunt | Where-Object { $_.Rule -eq 'Event log cleared via command line' -and "$($_.Evidence)" -match 'query' }).Count -eq 0)

# ---------- R99 ----------
$r99 = @(Invoke-Hunt | Where-Object { $_.Rule -eq 'msbuild proxy-execution of user-writable project' })
Check "R99-1: temp-dir .csproj fires medium" (($r99.Count -eq 1) -and ($r99[0].Severity -eq 'medium') -and ($r99[0].Entity -eq 'msbuild.exe') -and ($r99[0].Attck -eq 'T1127'))
Check "R99-2: system project path stays silent" (-not (@($r99 | Where-Object { "$($_.Evidence)" -match 'C:\\build\\svc' }).Count))

# ---------- wiring ----------
$logText = ($script:logs -join "`n")
Check "W: trace 'R98 log clear cmdline' present" ($logText.Contains('R98 log clear cmdline'))
Check "W: trace 'R99 msbuild proxy-execution' present" ($logText.Contains('R99 msbuild proxy-execution'))
Check "W: map 'T1070.001' = DefEvade" ($src.Contains("'T1070.001' = 'DefEvade'"))
Check "W: map 'T1127' = 'DefEvade'" ($src.Contains("'T1127' = 'DefEvade'"))
Check "W: FP-notes entries for both rules" (($src.Contains("'Event log cleared via command line' =")) -and ($src.Contains("'msbuild proxy-execution of user-writable project' =")))

if ($script:failed -gt 0) { Write-Host "test_v425: $script:failed FAILED" -ForegroundColor Red; exit 1 }
Write-Host 'test_v425: ALL PASS'
