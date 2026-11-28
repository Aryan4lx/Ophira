# test_v71.ps1 - v7.0 S1 structured finding joins (EvidenceTime + J* keys)
# House harness: extract New-HuntFindings + Get-InvariantDate from Ophira.ps1, stub the
# case-CSV layer, run rules over synthetic fixtures, assert on captured hunt_findings rows.
$ErrorActionPreference = 'Stop'
$script:src = Get-Content (Join-Path $PSScriptRoot '..\Ophira.ps1') -Raw

function Check { param([string]$Name, [bool]$Cond) if ($Cond) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:fail += 1 } }
$script:fail = 0

function Get-Fn { param([string]$Name)
    $m = [regex]::Match($script:src, "(?s)function $Name \{.*?\r?\n\}")
    if (-not $m.Success) { throw "function $Name not found" }
    return $m.Value
}

. ([ScriptBlock]::Create((Get-Fn 'Get-InvariantDate')))
. ([ScriptBlock]::Create((Get-Fn 'New-HuntFindings')))

$script:caseCsv = @{}
$script:saved = @{}
function Import-CaseCsv { param([string]$Name) $n = $Name -replace '\.csv$', ''; if ($script:caseCsv.ContainsKey($n)) { return @($script:caseCsv[$n]) }; return @() }
function Save-Rows { param([string]$Name, [object]$Rows) $script:saved[$Name] = @($Rows) }
function Write-CaseLog { param($_m) }
function Test-IsUserWritablePath { param([string]$p) return ($p -match '(?i)^c:\\users\\') }
function Get-KnownBadRegexes { return @() }
$script:Verbosity = 2

# ---------- fixtures ----------
$T = '2026-11-28'
$script:caseCsv['security_proc_events'] = @(
    [pscustomobject]@{ Time = "$T 10:00:00"; Account = 'jsmith'; LogonId = '0x1234'; NewProcess = 'C:\Windows\System32\svchost.exe'; CommandLine = ''; ParentProcess = 'C:\Users\jsmith\evil.exe'; NewProcessId = '0xabc'; CreatorPid = '0x1' }
    [pscustomobject]@{ Time = "$T 10:03:00"; Account = 'jsmith'; LogonId = '0x1234'; NewProcess = 'C:\Windows\Temp\runner.exe'; CommandLine = 'rundll32.exe javascript:Mmc20.Application...'; ParentProcess = 'C:\Windows\explorer.exe'; NewProcessId = '0xdef'; CreatorPid = '0x2' }
)
$script:caseCsv['security_kerberos'] = @(
    [pscustomobject]@{ Time = "$T 10:05:00"; EventId = '4768'; Account = 'jsmith'; IpAddress = '10.1.2.9 (0x123)' }
)
$script:caseCsv['sysmon_network'] = @(
    [pscustomobject]@{ Time = "$T 10:03:30"; Image = 'C:\Windows\Temp\implant.exe'; User = 'jsmith'; DestIp = '10.1.2.9'; DestPort = '88'; DestPortName = ''; SourceIp = '10.1.2.9' }
)
$script:caseCsv['security_task_install'] = @(
    [pscustomobject]@{ Time = "$T 11:00:00"; Account = 'jsmith'; TaskName = 'EvilTask'; Command = 'powershell -enc AAAA' }
)
$script:caseCsv['system_new_services'] = @(
    [pscustomobject]@{ Time = "$T 11:30:00"; Service = 'EvilSvc'; Binary = 'C:\Users\jsmith\tools\cmd.exe /c whoami'; Type = 'own process' }
)
# 17 distinct-parent R62 violations -> rule+severity cap 15 -> one overflow row
$capRows = @(1..17 | ForEach-Object { [pscustomobject]@{ Time = "$T 12:$(('{0:d2}' -f ($_ % 60))):00"; Account = 'jsmith'; LogonId = '0x1234'; NewProcess = 'C:\Windows\System32\svchost.exe'; CommandLine = ''; ParentProcess = "C:\Users\jsmith\evil$_.exe"; NewProcessId = "0x$_"; CreatorPid = '0x1' } })
$script:caseCsv['security_proc_events_cap'] = $capRows

function Invoke-Hunt { param([hashtable]$Csv)
    $script:caseCsv = $Csv
    $script:saved = @{}
    New-HuntFindings
    if ($script:saved.ContainsKey('hunt_findings')) { return @($script:saved['hunt_findings']) }
    return @()
}

$base = @{ 'security_proc_events' = $script:caseCsv['security_proc_events']; 'security_kerberos' = $script:caseCsv['security_kerberos']; 'sysmon_network' = $script:caseCsv['sysmon_network']; 'security_task_install' = $script:caseCsv['security_task_install']; 'system_new_services' = $script:caseCsv['system_new_services'] }

Write-Host '== S1 structured finding joins ==' -ForegroundColor Cyan

# 1. schema: every emitted row carries the 5 new columns
$rows = Invoke-Hunt $base
Check 'T1.1 hunt findings emitted' ($rows.Count -ge 5)
if ($rows.Count -gt 0) {
    $r = $rows[0]
    Check 'T1.1a EvidenceTime column' ($null -ne $r.PSObject.Properties['EvidenceTime'])
    Check 'T1.1b JAccount column' ($null -ne $r.PSObject.Properties['JAccount'])
    Check 'T1.1c JLogonId column' ($null -ne $r.PSObject.Properties['JLogonId'])
    Check 'T1.1d JProcess column' ($null -ne $r.PSObject.Properties['JProcess'])
    Check 'T1.1e JIp column' ($null -ne $r.PSObject.Properties['JIp'])
} else { Check 'T1.1a EvidenceTime column' $false; Check 'T1.1b JAccount column' $false; Check 'T1.1c JLogonId column' $false; Check 'T1.1d JProcess column' $false; Check 'T1.1e JIp column' $false }

# 2. R62 passes proc + time keys
$r62row = @($rows | Where-Object { $_.Rule -eq 'System process with wrong parent (genealogy violation)' })[0]
if ($r62row) {
    Check 'T1.2a R62 JProcess = child leaf' ("$($r62row.JProcess)" -eq 'svchost.exe')
    Check 'T1.2b R62 EvidenceTime = event time' ("$($r62row.EvidenceTime)" -like "$T 10:00*")
} else { Check 'T1.2a R62 JProcess = child leaf' $false; Check 'T1.2b R62 EvidenceTime = event time' $false }

# 3. R75 passes account + ip + proc keys
$r75row = @($rows | Where-Object { $_.Rule -like 'Kerberos ticket*' })[0]
if ($r75row) {
    Check 'T1.3a R75 JAccount' ("$($r75row.JAccount)" -eq 'jsmith')
    Check 'T1.3b R75 JIp' ("$($r75row.JIp)" -eq '10.1.2.9')
    Check 'T1.3c R75 JProcess' ("$($r75row.JProcess)" -eq 'implant.exe')
} else { Check 'T1.3a R75 JAccount' $false; Check 'T1.3b R75 JIp' $false; Check 'T1.3c R75 JProcess' $false }

# 4. R67 passes task keys
$r67row = @($rows | Where-Object { $_.Rule -eq 'Scheduled task with suspicious action' })[0]
if ($r67row) {
    Check 'T1.4a R67 JProcess = action token' ("$($r67row.JProcess)" -eq 'powershell')
    Check 'T1.4b R67 JAccount = installer' ("$($r67row.JAccount)" -eq 'jsmith')
    Check 'T1.4c R67 EvidenceTime' ("$($r67row.EvidenceTime)" -like "$T 11:00*")
} else { Check 'T1.4a R67 JProcess = action token' $false; Check 'T1.4b R67 JAccount = installer' $false; Check 'T1.4c R67 EvidenceTime' $false }

# 5. R68 passes service binary key
$r68row = @($rows | Where-Object { $_.Rule -eq 'LOLBin service binary (7045)' })[0]
if ($r68row) {
    Check 'T1.5a R68 JProcess = binary leaf' ("$($r68row.JProcess)" -eq 'cmd.exe')
} else { Check 'T1.5a R68 JProcess = binary leaf' $false }

# 6. R70 passes proc key
$r70row = @($rows | Where-Object { $_.Rule -like 'DCOM MMC20*' })[0]
if ($r70row) {
    Check 'T1.6a R70 JProcess = child leaf' ("$($r70row.JProcess)" -eq 'runner.exe')
} else { Check 'T1.6a R70 JProcess = child leaf' $false }

# 7. cap-path overflow row keeps the join keys from the proto row
$capCsv = @{ 'security_proc_events' = $capRows }
$capRowsOut = Invoke-Hunt $capCsv
$overflow = @($capRowsOut | Where-Object { "$($_.Entity)" -like '+ * more' })[0]
if ($overflow) {
    Check 'T1.7a overflow row exists' ($overflow.Rule -eq 'System process with wrong parent (genealogy violation)')
    Check 'T1.7b overflow keeps JProcess' ("$($overflow.JProcess)" -eq 'svchost.exe')
} else { Check 'T1.7a overflow row exists' $false; Check 'T1.7b overflow keeps JProcess' $false }

# 8. wiring pins on source text
Check 'T1.8a $find optional params' ($script:src -match [regex]::Escape('[string]$etime = [string]$jacct') -or $script:src -match [regex]::Escape("[string]`$etime = '', [string]`$jacct = ''"))
Check 'T1.8b row build carries keys' ($script:src -match 'EvidenceTime = \$etime' -and $script:src -match 'JAccount = \$jacct' -and $script:src -match 'JProcess = \$jproc' -and $script:src -match 'JIp = \$jip' -and $script:src -match 'JLogonId = \$jlogonid')
Check 'T1.8c cap path propagates keys' ($script:src -match [regex]::Escape('Entity = "+ $($rCap[$capKey] - 15) more"; Attck = $proto.Attck; Evidence') -and $script:src -match 'EvidenceTime = \$proto\.EvidenceTime')

Write-Host ''
if ($script:fail -gt 0) { Write-Host "test_v71: $($script:fail) FAILURE(S)" -ForegroundColor Red; exit 1 } else { Write-Host 'test_v71: ALL PASS' -ForegroundColor Green }
