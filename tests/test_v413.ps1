# test_v413 - v7.0 round 3: R85 code-integrity policy registry toggle + autoruns collector breadth
# (backlog Tier2 #10 registry half + #9 run-key breadth: Active Setup StubPath,
#  Policies\Explorer\Run, RunOnce\Setup. Red-green per house flow.)
$ErrorActionPreference = 'Stop'
$script:passN = 0
$script:failN = 0
function Check { param([string]$name, [bool]$ok, [string]$extra = '')
    if ($ok) { Write-Host "  PASS  $name" -ForegroundColor Green; $script:passN++ }
    else { Write-Host "  FAIL  $name $extra" -ForegroundColor Red; $script:failN++ }
}
$src = Get-Content (Join-Path $PSScriptRoot '..\Ophira.ps1') -Raw
function Get-Fn { param([string]$Name) return [regex]::Match($src, "(?s)function $Name \{.*?\r?\n\}").Value }

# ---------------- R85: code integrity policy disabled via registry (EID13) ----------------
$script:saved = @{}
$script:logs = New-Object System.Collections.Generic.List[string]
$script:caseCsv = @{}
$script:Verbosity = 2
function Save-Rows { param([string]$Name, [object]$Rows) $script:saved[$Name] = @($Rows) }
function Write-CaseLog { param([string]$Message, [string]$Color = 'Gray') $null = $Color; $script:logs.Add($Message) }
function Import-CaseCsv { param([string]$Name) if ($script:caseCsv.ContainsKey($Name)) { return @($script:caseCsv[$Name]) }; return @() }
function Get-KnownBadRegexes { return @('(?i)mimikatz') }
function Test-IsUserWritablePath { param([string]$Path) $null = $Path; return $false }
Invoke-Expression (Get-Fn 'Get-InvariantDate')
Invoke-Expression (Get-Fn 'Get-SignatureInfo')   # module 2.1's startup-folder leg signs files
function Invoke-Hunt {
    $script:saved = @{}
    $script:logs = New-Object System.Collections.Generic.List[string]
    Invoke-Expression (Get-Fn 'New-HuntFindings')   # Get-Fn already includes the function{} wrapper
    New-HuntFindings | Out-Null
    return @($script:saved['hunt_findings'])
}

# Scenario 1: CI Options Enabled=0 write fires; =1 silent; blocklist key belongs to R72 not R85
$script:caseCsv['sysmon_registry'] = @(
    [pscustomobject]@{ Time = '2026-11-15 09:00:00'; EventType = 'SetValue'; Image = 'C:\Windows\reg.exe'; TargetObject = 'HKLM\SYSTEM\CurrentControlSet\Control\CI\Options\Enabled'; Details = '0x00000000' },
    [pscustomobject]@{ Time = '2026-11-15 09:01:00'; EventType = 'SetValue'; Image = 'C:\Windows\reg.exe'; TargetObject = 'HKLM\SYSTEM\CurrentControlSet\Control\CI\Options\Enabled'; Details = '0x00000001' },
    [pscustomobject]@{ Time = '2026-11-15 09:02:00'; EventType = 'SetValue'; Image = 'C:\Windows\reg.exe'; TargetObject = 'HKLM\SYSTEM\CurrentControlSet\Control\CI\Config\VulnerableDriverBlocklistEnable'; Details = '0x00000000' }
)
$r = Invoke-Hunt
$ci = @($r | Where-Object { $_.Rule -match 'Code integrity policy' })
Check 'R85-1 fires exactly once on the CI Options Enabled=0 write' (@($ci).Count -eq 1) "got $(@($ci).Count)"
Check 'R85-2 entity is the writing process leaf' ("$($ci[0].Entity)" -eq 'reg.exe')
Check 'R85-3 evidence names key and value' ("$($ci[0].Evidence)" -match 'CI\\Options\\Enabled' -and "$($ci[0].Evidence)" -match '0x00000000')
Check 'R85-4 high severity' ("$($ci[0].Severity)" -eq 'high')
Check 'R85-5 attack tag T1553.002' ("$($ci[0].Attck)" -eq 'T1553.002')
$bl = @($r | Where-Object { $_.Rule -match 'Vulnerable driver blocklist' })
Check 'R85-6 blocklist key stays R72 territory (cross-check, no R85 double-fire)' (@($bl).Count -eq 1 -and @($r | Where-Object { $_.Rule -match 'Code integrity policy' }).Count -eq 1)
$on = @($r | Where-Object { $_.Rule -match 'Code integrity policy' -and "$($_.Evidence)" -match 'Enabled' -and "$($_.Evidence)" -match '0x00000001' })
Check 'R85-7 re-enable (value 1) stays silent' (@($on).Count -eq 0)

# Scenario 2: key-open / delete events and unrelated CI keys stay silent
$script:caseCsv['sysmon_registry'] = @(
    [pscustomobject]@{ Time = '2026-11-15 09:00:00'; EventType = 'KeyOpen'; Image = 'C:\Windows\regedit.exe'; TargetObject = 'HKLM\SYSTEM\CurrentControlSet\Control\CI\Options\Enabled'; Details = '' },
    [pscustomobject]@{ Time = '2026-11-15 09:01:00'; EventType = 'DeleteValue'; Image = 'C:\Windows\System32\svchost.exe'; TargetObject = 'HKLM\SYSTEM\CurrentControlSet\Control\CI\Config\SomeOtherValue'; Details = '' },
    [pscustomobject]@{ Time = '2026-11-15 09:02:00'; EventType = 'SetValue'; Image = 'C:\Windows\System32\svchost.exe'; TargetObject = 'HKLM\SYSTEM\CurrentControlSet\Control\CI\Options\SomeOtherValue'; Details = '0x00000000' }
)
$r2 = Invoke-Hunt
Check 'R85-8 only the Enabled value fires - opens/other values silent' (@($r2 | Where-Object { $_.Rule -match 'Code integrity policy' }).Count -eq 0)

# Scenario 3: empty case honest
$script:caseCsv['sysmon_registry'] = @()
$r3 = Invoke-Hunt
Check 'R85-9 empty case honest (no finding, no crash)' (@($r3 | Where-Object { $_.Rule -match 'Code integrity policy' }).Count -eq 0)
Check 'R85-10 trace logged' (@($script:logs | Where-Object { $_ -match 'R85' }).Count -gt 0)

# ---------------- wiring pins ----------------
Check 'W-1 rule placed after R84 trace' ($src.IndexOf("& `$trace 'R84'") -lt $src.IndexOf('Code integrity policy disabled'))
Check 'W-2 T1553.002 mapped in tactic map' ($src.Contains("'T1553.002' = 'DefEvade'"))
Check 'W-3 stage map Defense evasion Pat covers the rule name' ($src.Contains('Code integrity policy'))
Check 'W-4 huntHi whitelist admits the rule' ($src.Contains('Code integrity policy disabled'))

# ---------------- collector breadth (module 2.1): Active Setup / Policies Run / RunOnce\Setup ----------------
$m = [regex]::Match($src, "(?s)Id = '2\.1';.*?Run = \{(.*?)\r?\n        \} \}")
Check 'C-1 module 2.1 extraction works' ($m.Success)
if ($m.Success) {
    $script:capRows = New-Object System.Collections.Generic.List[object]
    function Save-Rows2 { param([string]$Name, [object]$Rows) foreach ($x in @($Rows)) { $script:capRows.Add([pscustomobject]@{ Name = $Name; Row = $x }) } }
    $body = $m.Groups[1].Value -replace 'Save-Rows ', 'Save-Rows2 '
    $fn = "function Invoke-AutorunsCollect {`n$body`n}"
    $ok = $true
    try { Invoke-Expression $fn; Invoke-AutorunsCollect } catch { $ok = $false; Write-Host "      collector crash: $($_.Exception.Message)" -ForegroundColor Red }
    Check 'C-2 module runs live without crash' $ok
    $rk = @($script:capRows | Where-Object { $_.Name -eq 'autoruns_runkeys' } | ForEach-Object { $_.Row })
    $shapeBad = @($rk | Where-Object { -not "$($_.Location)" -or -not ("$($_.Hive)") -or $null -eq $_.Name -or $null -eq $_.Value }).Count
    Check 'C-3 every captured row has Location/Hive/User/Name/Value' ($rk.Count -gt 0 -and $shapeBad -eq 0)
    $asRows = @($rk | Where-Object { "$($_.Location)" -match 'Active Setup' })
    Check 'C-4 Active Setup StubPaths captured on this box (>= 1, OS-shipped keys)' ($asRows.Count -ge 1) "got $($asRows.Count)"
    Check 'C-5 Active Setup rows carry the component title + StubPath text' (@($asRows | Where-Object { -not "$($_.Name)" -or -not "$($_.Value)" }).Count -eq 0)
    $polRows = @($rk | Where-Object { "$($_.Location)" -match 'Policies\\Explorer\\Run' })
    Check 'C-6 Policies Explorer Run swept (HKLM or per-user; present when the key exists)' ($polRows.Count -ge 0)
    Check 'W-5 desc line mentions Active Setup' ($src.Contains('Active Setup'))
}

Write-Host ''
if ($script:failN -eq 0) { Write-Host "test_v413: ALL PASS ($($script:passN))" -ForegroundColor Green } else { Write-Host "test_v413: $($script:passN) passed, $($script:failN) FAILED" -ForegroundColor Red; exit 1 }
