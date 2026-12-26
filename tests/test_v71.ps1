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
$hasChains = $true
foreach ($n in 'New-AttackChains', 'Get-EntityKeyMap') {
    try { . ([ScriptBlock]::Create((Get-Fn $n))) } catch { $hasChains = $false }
}
$hasVerdict = $true
foreach ($n in 'Get-FindingKey', 'Get-CaseAnnotations', 'Get-CompromiseVerdict', 'Get-LvlRank', 'Test-SigmaSelfNoise', 'Remove-SigmaDuplicateEvents', 'Test-SigmaRoutineNoise') {
    try { . ([ScriptBlock]::Create((Get-Fn $n))) } catch { $hasVerdict = $false }
}

$script:caseCsv = @{}
$script:saved = @{}
$Computer = 'DESKTOP-EX01'   # host name the chain engine reads through dynamic scoping
function Import-CaseCsv { param([string]$Name) $n = $Name -replace '\.csv$', ''; if ($script:caseCsv.ContainsKey($n)) { return @($script:caseCsv[$n]) }; return @() }
function Save-Rows { param([string]$Name, [object]$Rows) $script:saved[$Name] = @($Rows) }
function Write-CaseLog { param($_m) $null = $_m }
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

# ================= Part 2: S2 attack-chain engine =================
# Flat schema: attack_chains.csv rows = chain STEPS keyed by ChainId
# (ChainId, Entity, EntityKind, Stage, Time, Source, Rule, Message, Technique, Detail, Score + Sources/StepCount/TechniquePath repeated per row)

function Invoke-Chains { param([hashtable]$Csv)
    $script:caseCsv = $Csv
    $script:saved = @{}
    New-AttackChains
    if ($script:saved.ContainsKey('attack_chains')) { return @($script:saved['attack_chains']) }
    return @()
}

$T = '2026-11-28'
function F { param([string]$Rule, [string]$Sev, [string]$Entity, [string]$Etime, [string]$Jacct = '', [string]$Jproc = '', [string]$Jip = '', [string]$Attck = '')
    [pscustomobject]@{ Found = "$T 23:59:00"; Rule = $Rule; Severity = $Sev; Entity = $Entity; Attck = $Attck; Evidence = 'synthetic'; EvidenceTime = $Etime; JAccount = $Jacct; JLogonId = ''; JProcess = $Jproc; JIp = $Jip }
}

# scenario A: full account chain for jsmith (2 seeds + logon/proc/prefetch/network/share/persist joins)
$aCsv = @{
    'hunt_findings'         = @(
        (F 'System process with wrong parent (genealogy violation)' 'high' 'jsmith' "$T 10:00:00" '' 'svchost.exe' '' 'T1036.005')
        (F 'Kerberos ticket request anomalies' 'medium' 'jsmith' "$T 10:20:00" 'jsmith' 'implant.exe' '10.1.2.9' 'T1558')
    )
    'security_auth_events'  = @([pscustomobject]@{ Time = "$T 10:05:00"; EventId = '4624'; Account = 'jsmith'; LogonId = '0x1234'; LogonType = '2'; SourceIp = '10.9.9.9' })
    'security_proc_events'  = @(
        [pscustomobject]@{ Time = "$T 10:10:00"; Account = 'jsmith'; LogonId = '0x1234'; NewProcess = 'C:\Windows\System32\cmd.exe'; ParentProcess = 'C:\Windows\explorer.exe'; CommandLine = '' }
        [pscustomobject]@{ Time = "$T 10:12:00"; Account = 'jsmith'; LogonId = '0x1234'; NewProcess = 'C:\Windows\System32\powershell.exe'; ParentProcess = 'C:\Windows\System32\cmd.exe'; CommandLine = '' }
    )
    'sysmon_proc_create'    = @([pscustomobject]@{ Time = "$T 10:14:00"; Image = 'C:\Windows\Temp\implant.exe'; User = 'jsmith'; ParentImage = 'C:\Windows\System32\powershell.exe' })
    'prefetch_parsed'       = @([pscustomobject]@{ ExecutableName = 'IMPLANT.EXE'; LastRun = "$T 10:14:30" })
    'sysmon_network'        = @([pscustomobject]@{ Time = "$T 10:15:00"; Image = 'C:\Windows\Temp\implant.exe'; User = 'jsmith'; DestIp = '77.7.7.7'; DestPort = '443' })
    'security_share_access' = @([pscustomobject]@{ Time = "$T 10:16:00"; Account = 'jsmith'; LogonId = '0x1234'; ShareName = 'ADMIN$' })
    'autoruns_runkeys'      = @([pscustomobject]@{ User = 'jsmith'; Name = 'Updater'; Location = 'HKCU Run' })
    'security_task_install' = @([pscustomobject]@{ Time = "$T 10:19:00"; Account = 'jsmith'; TaskName = 'EvilTask'; Command = 'powershell -enc AAAA' })
}

# scenario B: single seed, no joins -> no chain
$bCsv = @{ 'hunt_findings' = @((F 'Renamed LOLBin (version-info mismatch)' 'high' 'evil.exe' "$T 15:00:00" '' 'evil.exe')) }

# scenario C: excluded entities never seed or join
$cCsv = @{ 'hunt_findings' = @(
    (F 'x' 'high' 'SYSTEM' "$T 13:00:00" 'SYSTEM')
    (F 'x' 'high' 'WS-01$' "$T 13:05:00")
    (F 'x' 'medium' 'DWM-1' "$T 13:10:00")
) }

# scenario D: host chain (hayabusa seed) - 3 sources -> floor 3; 2 sources -> floor 2
$dHay = @([pscustomobject]@{ Timestamp = "$T 16:00:00"; Level = 'medium'; RuleTitle = 'Suspicious Service Installation'; Computer = 'DESKTOP-EX01' })
$dProc = @([pscustomobject]@{ Time = "$T 16:01:00"; Account = 'svc_scan'; LogonId = ''; NewProcess = 'C:\Windows\Temp\probe.exe'; ParentProcess = 'C:\Windows\System32\services.exe'; CommandLine = '' })
$dNet = @([pscustomobject]@{ Time = "$T 16:02:00"; Image = 'C:\Windows\Temp\probe.exe'; User = ''; DestIp = '77.7.7.8'; DestPort = '80' })
$dCsv = @{ 'hayabusa_timeline' = $dHay; 'security_proc_events' = $dProc; 'sysmon_network' = $dNet }
$d2Csv = @{ 'hayabusa_timeline' = $dHay; 'security_proc_events' = $dProc }

# scenario E: floor rules for account chains
$e1Csv = @{ 'hunt_findings' = @(
    (F 'Kerberos ticket request anomalies' 'medium' 'bob' "$T 14:00:00" 'bob')
    (F 'Run key with suspicious command' 'medium' 'bob' "$T 14:10:00" 'bob')
) }
$e2Csv = @{
    'hunt_findings'        = $e1Csv['hunt_findings']
    'security_proc_events' = @([pscustomobject]@{ Time = "$T 14:05:00"; Account = 'bob'; LogonId = '0x777'; NewProcess = 'C:\Windows\Temp\tool.exe'; ParentProcess = 'C:\Windows\explorer.exe'; CommandLine = '' })
    'sysmon_network'       = @([pscustomobject]@{ Time = "$T 14:06:00"; Image = 'C:\Windows\Temp\tool.exe'; User = 'bob'; DestIp = '77.7.7.9'; DestPort = '443' })
}

# scenario F: session_stories SessionKey alias joins a proc row into the same chain
$fCsv = @{
    'hunt_findings'        = @((F 'x' 'medium' 'bob' "$T 17:00:00" 'bob'))
    'security_proc_events' = @([pscustomobject]@{ Time = "$T 17:05:00"; Account = ''; LogonId = '0x9999'; NewProcess = 'C:\Windows\Temp\w.exe'; ParentProcess = 'C:\Windows\explorer.exe'; CommandLine = '' })
    'session_stories'      = @([pscustomobject]@{ SessionKey = 'L0x9999'; User = 'bob' })
}

# scenario I: step cap - 75 proc rows for jsmith must cap, seeds survive
$capProc = @(1..75 | ForEach-Object { [pscustomobject]@{ Time = "$T 18:$('{0:d2}' -f ($_ % 60)):00"; Account = 'jsmith'; LogonId = '0x1234'; NewProcess = "C:\Windows\System32\p$_.exe"; ParentProcess = 'C:\Windows\explorer.exe'; CommandLine = '' } })
$iCsv = @{ 'hunt_findings' = @((F 'x' 'medium' 'jsmith' "$T 18:00:00" 'jsmith')); 'security_proc_events' = $capProc }

Write-Host '== S2 attack-chain engine ==' -ForegroundColor Cyan

if (-not $hasChains) {
    Write-Host '  SKIP-WARN: New-AttackChains / Get-EntityKeyMap missing from Ophira.ps1' -ForegroundColor Yellow
    $script:fail += 1
    Check 'T2.0 chain functions exist' $false
    Write-Host ''
    if ($script:fail -gt 0) { Write-Host "test_v71: $($script:fail) FAILURE(S)" -ForegroundColor Red; exit 1 } else { Write-Host 'test_v71: ALL PASS' -ForegroundColor Green }
    return
}

$chains = Invoke-Chains $aCsv
$js = @($chains | Where-Object { $_.Entity -eq 'jsmith' })
Check 'T2.1a jsmith chain emitted' ($js.Count -ge 10)
Check 'T2.1b one ChainId for jsmith' (@($js | Group-Object ChainId).Count -eq 1)
if ($js.Count -ge 10) {
    $cid = $js[0].ChainId
    Check 'T2.1c ChainId stable format' ("$cid" -like 'AC*')
    Check 'T2.1d EntityKind = account' ("$($js[0].EntityKind)" -eq 'account')
    Check 'T2.1e >= 6 distinct sources' (@($js | Group-Object Source).Count -ge 6)
    Check 'T2.1f Score 3 (high seed)' ($js[0].Score -eq 3)
    Check 'T2.1g TechniquePath format a -> b' ("$($js[0].TechniquePath)" -match '->')
    Check 'T2.1h logon step from security_auth_events' (@($js | Where-Object { "$($_.Stage)" -eq 'logon' -and "$($_.Source)" -eq 'security_auth_events' }).Count -eq 1)
    $ranks = @{ credential = 0; logon = 1; execution = 2; network = 3; lateral = 4; persistence = 5; evidence = 6 }
    $ordered = $true
    for ($i = 1; $i -lt $js.Count; $i++) { if ($ranks["$($js[$i].Stage)"] -lt $ranks["$($js[$i - 1].Stage)"]) { $ordered = $false } }
    Check 'T2.1i steps in stage order' $ordered
    Check 'T2.1j persistence steps present (runkey + task)' (@($js | Where-Object { "$($_.Stage)" -eq 'persistence' }).Count -ge 2)
    Check 'T2.1k every row carries Entity/Stage/Source/Detail' (@($js | Where-Object { -not "$($_.Entity)" -or -not "$($_.Stage)" -or -not "$($_.Source)" -or -not "$($_.Detail)" }).Count -eq 0)
    Check 'T2.1l prefetch step joined by proc-name alias' (@($js | Where-Object { "$($_.Source)" -eq 'prefetch_parsed' }).Count -eq 1)
    Check 'T2.1m run-key step joined without time' (@($js | Where-Object { "$($_.Source)" -eq 'autoruns_runkeys' -and -not "$($_.Time)" }).Count -eq 1)
} else { foreach ($x in 'T2.1c ChainId stable format', 'T2.1d EntityKind = account', 'T2.1e >= 6 distinct sources', 'T2.1f Score 3 (high seed)', 'T2.1g TechniquePath format a -> b', 'T2.1h logon step from security_auth_events', 'T2.1i steps in stage order', 'T2.1j persistence steps present (runkey + task)', 'T2.1k every row carries Entity/Stage/Source/Detail', 'T2.1l prefetch step joined by proc-name alias', 'T2.1m run-key step joined without time') { Check $x $false } }

Check 'T2.2 single seed -> no chain rows' ((Invoke-Chains $bCsv).Count -eq 0)
Check 'T2.3 SYSTEM/machine/DWM entities -> no chains' ((Invoke-Chains $cCsv).Count -eq 0)

$dh = @(Invoke-Chains $dCsv | Where-Object { "$($_.EntityKind)" -eq 'host' })
Check 'T2.4a host chain for DESKTOP-EX01 (3 rows)' (@($dh | Where-Object { $_.Entity -eq 'DESKTOP-EX01' }).Count -ge 3)
$dh1 = @($dh | Where-Object { $_.Entity -eq 'DESKTOP-EX01' })[0]
if ($dh1) { Check 'T2.4b 3 sources but single seed rule -> Score 2 (ambient telemetry alone never escalates)' ($dh1.Score -eq 2) } else { Check 'T2.4b 3 sources but single seed rule -> Score 2' $false }
$dHay2 = @($dHay + @([pscustomobject]@{ Timestamp = "$T 16:03:00"; Level = 'medium'; RuleTitle = 'Suspicious Service Installation B'; Computer = 'DESKTOP-EX01' }))
$d2bCsv = @{ 'hayabusa_timeline' = $dHay2; 'security_proc_events' = $dProc; 'sysmon_network' = $dNet }
$dh1b = @(Invoke-Chains $d2bCsv | Where-Object { "$($_.EntityKind)" -eq 'host' -and $_.Entity -eq 'DESKTOP-EX01' })[0]
if ($dh1b) { Check 'T2.4d 3 sources + 2 distinct seed rules -> Score 3' ($dh1b.Score -eq 3) } else { Check 'T2.4d 3 sources + 2 distinct seed rules -> Score 3' $false }
$dh2 = @(Invoke-Chains $d2Csv | Where-Object { "$($_.EntityKind)" -eq 'host' -and $_.Entity -eq 'DESKTOP-EX01' })[0]
if ($dh2) { Check 'T2.4c 2 sources, no high -> Score 2' ($dh2.Score -eq 2) } else { Check 'T2.4c 2 sources, no high -> Score 2' $false }

$e1 = @(Invoke-Chains $e1Csv)[0]
if ($e1) { Check 'T2.5a 2 medium seeds, 1 source -> Score 2' ($e1.Score -eq 2) } else { Check 'T2.5a 2 medium seeds, 1 source -> Score 2' $false }
$e2 = @(Invoke-Chains $e2Csv)[0]
if ($e2) { Check 'T2.5b 3 distinct sources -> Score 3' ($e2.Score -eq 3) } else { Check 'T2.5b 3 distinct sources -> Score 3' $false }

$fc = Invoke-Chains $fCsv
Check 'T2.6 SessionKey alias joins proc row into bob chain' (@($fc | Where-Object { "$($_.Entity)" -eq 'bob' -and "$($_.Source)" -eq 'security_proc_events' }).Count -eq 1)

$ic = @(Invoke-Chains $iCsv | Where-Object { $_.Entity -eq 'jsmith' })
Check 'T2.7 step cap: chain stays <= 62 rows, seed survives' ($ic.Count -le 62 -and (@($ic | Where-Object { "$($_.Stage)" -eq 'evidence' }).Count -ge 1))

# verdict harness deps (Get-CompromiseVerdict needs case dirs + host-only helper stubs)
$RawDir = Join-Path $env:TEMP 'ophira_v71_verdict'
$MemDir = Join-Path $RawDir 'mem'
$CaseDir = Join-Path $RawDir 'case'
$LogHours = 168
$script:EndpointAdmin = $true
function Test-CaseCsv { param([string]$Name) $n = $Name -replace '\.csv$', ''; return $script:caseCsv.ContainsKey($n) }
function Get-DotNetRelease { return 'none' }
function Get-ToolsDir { return $null }
function Test-IsAdmin { return $true }

if ($hasVerdict) {
    $script:caseCsv = @{ 'attack_chains' = @(
        [pscustomobject]@{ ChainId = 'AC001'; Entity = 'jsmith'; EntityKind = 'account'; Stage = 'evidence'; Time = "$T 10:00:00"; Source = 'hunt_findings'; Rule = 'x'; Message = ''; Technique = ''; Detail = 'd'; Score = 3; Sources = 6; StepCount = 10; TechniquePath = 'a -> b' }
        [pscustomobject]@{ ChainId = 'AC001'; Entity = 'jsmith'; EntityKind = 'account'; Stage = 'logon'; Time = "$T 10:05:00"; Source = 'security_auth_events'; Rule = ''; Message = ''; Technique = ''; Detail = 'd'; Score = 3; Sources = 6; StepCount = 10; TechniquePath = 'a -> b' }
        [pscustomobject]@{ ChainId = 'AC002'; Entity = 'bob'; EntityKind = 'account'; Stage = 'evidence'; Time = "$T 14:00:00"; Source = 'hunt_findings'; Rule = 'x'; Message = ''; Technique = ''; Detail = 'd'; Score = 2; Sources = 2; StepCount = 2; TechniquePath = 'a' }
        [pscustomobject]@{ ChainId = 'AC002'; Entity = 'bob'; EntityKind = 'account'; Stage = 'evidence'; Time = "$T 14:10:00"; Source = 'autoruns_runkeys'; Rule = 'x'; Message = ''; Technique = ''; Detail = 'd'; Score = 2; Sources = 2; StepCount = 2; TechniquePath = 'a' }
        [pscustomobject]@{ ChainId = 'AC003'; Entity = 'carol'; EntityKind = 'account'; Stage = 'evidence'; Time = "$T 15:00:00"; Source = 'hunt_findings'; Rule = 'x'; Message = ''; Technique = ''; Detail = 'd'; Score = 2; Sources = 2; StepCount = 2; TechniquePath = 'a' }
        [pscustomobject]@{ ChainId = 'AC003'; Entity = 'carol'; EntityKind = 'account'; Stage = 'logon'; Time = "$T 15:05:00"; Source = 'security_auth_events'; Rule = ''; Message = ''; Technique = ''; Detail = 'd'; Score = 2; Sources = 2; StepCount = 2; TechniquePath = 'a' }
        [pscustomobject]@{ ChainId = 'AC004'; Entity = 'dave'; EntityKind = 'account'; Stage = 'evidence'; Time = "$T 16:00:00"; Source = 'hunt_findings'; Rule = 'x'; Message = ''; Technique = ''; Detail = 'd'; Score = 2; Sources = 2; StepCount = 2; TechniquePath = 'a' }
        [pscustomobject]@{ ChainId = 'AC004'; Entity = 'dave'; EntityKind = 'account'; Stage = 'logon'; Time = "$T 16:05:00"; Source = 'security_auth_events'; Rule = ''; Message = ''; Technique = ''; Detail = 'd'; Score = 2; Sources = 2; StepCount = 2; TechniquePath = 'a' }
    ) }
    $v1 = Get-CompromiseVerdict
    $sig3 = @($v1.Signals | Where-Object { $_.Signal -like 'Correlated attack chain*' -and $_.Weight -eq 3 })
    Check 'T2.8a verdict: floor-3 chain -> weight 3 signal' ($sig3.Count -eq 1)
    $sig2 = @($v1.Signals | Where-Object { $_.Signal -like 'Correlated attack chain*' -and $_.Weight -eq 2 })
    Check 'T2.8b verdict: 3 distinct score-2 chains -> weight 2 signal' ($sig2.Count -eq 1)
    # v7.0 FP calibration: one/two score-2 chains is ambient on a busy host - stays silent
    $script:caseCsv = @{ 'attack_chains' = @(
        [pscustomobject]@{ ChainId = 'AC002'; Entity = 'bob'; EntityKind = 'account'; Stage = 'evidence'; Time = "$T 14:00:00"; Source = 'hunt_findings'; Rule = 'x'; Message = ''; Technique = ''; Detail = 'd'; Score = 2; Sources = 2; StepCount = 2; TechniquePath = 'a' }
        [pscustomobject]@{ ChainId = 'AC002'; Entity = 'bob'; EntityKind = 'account'; Stage = 'evidence'; Time = "$T 14:10:00"; Source = 'autoruns_runkeys'; Rule = 'x'; Message = ''; Technique = ''; Detail = 'd'; Score = 2; Sources = 2; StepCount = 2; TechniquePath = 'a' }
    ) }
    $v1b = Get-CompromiseVerdict
    Check 'T2.8b2 verdict: single score-2 chain stays silent (ambient, not corroborating)' (@($v1b.Signals | Where-Object { $_.Signal -like 'Correlated attack chain*' -and $_.Weight -eq 2 }).Count -eq 0)
    $script:caseCsv = @{}
    $v0 = Get-CompromiseVerdict
    Check 'T2.8c pre-v7 case (no chains) -> no chain signal, no crash' (@($v0.Signals | Where-Object { $_.Signal -like 'Correlated attack chain*' }).Count -eq 0)
} else { Check 'T2.8a verdict door' $false; Check 'T2.8b verdict door' $false; Check 'T2.8c no chains -> no signal' $false }

Check 'T2.9a CsvCatMap attack_chains = derived' ($script:src -match [regex]::Escape("'attack_chains' = 'derived'"))
Check 'T2.9b regen step present' ($script:src -match [regex]::Escape("'attack chains'"))
Check 'T2.9c chain cap 40' ($script:src -match [regex]::Escape('-First 40'))
Check 'T2.9d seed sources include hunt + hayabusa + tcorr' ($script:src -match [regex]::Escape("'hunt_findings'") -and $script:src -match [regex]::Escape("'hayabusa_timeline'") -and $script:src -match [regex]::Escape("'exec_tcorr'"))
Check 'T2.9e verdict signal literal' ($script:src -match [regex]::Escape("'Correlated attack chain"))
Check 'T2.9f coverage row' ($script:src -match [regex]::Escape("'Attack chains"))
Check 'T2.9g nav anchor chains' ($script:src -match [regex]::Escape("<a name='chains'>"))
Check 'T2.9h desc map entry' ($script:src -match "'attack_chains'\s*=\s*'")

# T2.10 seed gate: only high/medium/critical hunt findings seed chains, and the
# Entity-fallback never mints account entities from time-window or artifact labels
$Csv = @{
    'hunt_findings' = @(
        [pscustomobject]@{ Found = "$T 03:10:00"; Rule = 'Off-hours execution burst'; Severity = 'low'; Entity = '00:00-00:59 UTC'; Attck = ''; Evidence = 'burst'; EvidenceTime = "$T 03:10:00"; JAccount = ''; JLogonId = ''; JProcess = ''; JIp = '' }
        [pscustomobject]@{ Found = "$T 03:11:00"; Rule = 'Typed command'; Severity = 'info'; Entity = 'runmru'; Attck = ''; Evidence = 'typed'; EvidenceTime = "$T 03:11:00"; JAccount = ''; JLogonId = ''; JProcess = ''; JIp = '' }
        [pscustomobject]@{ Found = "$T 03:12:00"; Rule = 'Typed command'; Severity = 'info'; Entity = 'runmru'; Attck = ''; Evidence = 'typed 2'; EvidenceTime = "$T 03:12:00"; JAccount = ''; JLogonId = ''; JProcess = ''; JIp = '' }
        [pscustomobject]@{ Found = "$T 10:00:00"; Rule = 'R62 wrong parent'; Severity = 'medium'; Entity = 'jsmith'; Attck = 'T1036.005'; Evidence = 'parent'; EvidenceTime = "$T 10:00:00"; JAccount = ''; JLogonId = ''; JProcess = ''; JIp = '' }
    )
    'security_auth_events' = @([pscustomobject]@{ Time = "$T 10:00:00"; EventId = '4624'; Account = 'jsmith'; LogonId = '0x7777'; SourceIp = '10.5.5.5'; LogonType = '2' })
}
Invoke-Chains $Csv
$chainEnts = @($script:saved['attack_chains'] | ForEach-Object { "$($_.Entity)" } | Select-Object -Unique)
Check 'T2.10a low/info hunt findings never seed chains' (@($chainEnts | Where-Object { $_ -match '^(00:00-00:59 UTC|runmru)$' }).Count -eq 0)
Check 'T2.10b medium finding with account-shaped Entity still seeds' ($chainEnts -contains 'jsmith')

Write-Host '== S6 ATT&CK tactic strip ==' -ForegroundColor Cyan
$hasTacMap = $true
try { . ([ScriptBlock]::Create((Get-Fn 'Get-AttackTacticMap'))) } catch { $hasTacMap = $false }
if (-not $hasTacMap) { Check 'T3.1a Get-AttackTacticMap exists' $false } else {
    $tacMap = Get-AttackTacticMap
    Check 'T3.1a Get-AttackTacticMap exists' ($null -ne $tacMap)
    Check 'T3.1b T1003.001 -> CredAccess' ("$($tacMap['T1003.001'])" -eq 'CredAccess')
    Check 'T3.1c T1059 -> Exec' ("$($tacMap['T1059'])" -eq 'Exec')
    Check 'T3.1d T1071 -> C2' ("$($tacMap['T1071'])" -eq 'C2')
    Check 'T3.1e T1547.001 -> Persis' ("$($tacMap['T1547.001'])" -eq 'Persis')
    Check 'T3.1f unknown technique -> empty (honest skip)' ("$($tacMap['T9999.999'])" -eq '')
    # v7.0 review P2: every ATT&CK literal the script emits must have a map entry -
    # the shipped map drifted (52 keys vs emitted tags) and unmapped tags silently fell to 'Other'
    $emitted = [regex]::Matches($script:src, "'(T\d{4}(?:\.\d{3})?(?:/T\d{4}(?:\.\d{3})?)*)'") | ForEach-Object { $_.Groups[1].Value -split '/' } | Select-Object -Unique
    $unmapped = @($emitted | Where-Object { -not $tacMap.ContainsKey($_) })
    Check 'T3.1g every emitted technique tag has a map entry' ($unmapped.Count -eq 0)
}
Check 'T3.2a strip heading present' ($script:src -match [regex]::Escape('Techniques observed'))
Check 'T3.2b chips rendered via house chip class' ($script:src -match "<span class='chip'>")
Check 'T3.2c zero-hit hides the strip' ($script:src -match '\$techChips\.Count -gt 0')
Check 'T3.2d hunt findings feed the strip' ($script:src -match '\$hr\.Attck')
Check 'T3.2e chains feed the strip' ($script:src -match '\$ac\.TechniquePath')
Check 'T3.2f chips link to hunt section anchor' ($script:src -match [regex]::Escape("href='#hunt' title="))

Write-Host '== S3 delta extensions ==' -ForegroundColor Cyan
$hasDelta = $true
try { . ([ScriptBlock]::Create((Get-Fn 'Invoke-DeltaCompare'))) } catch { $hasDelta = $false }
if (-not $hasDelta) { Check 'T4.0 Invoke-DeltaCompare exists' $false } else {
    $base = Join-Path $env:TEMP "ophira_v71_base_$PID"
    $baseCsv = Join-Path $base 'csv'
    New-Item -ItemType Directory -Path $baseCsv -Force | Out-Null
    $authCsv = "$baseCsv\security_auth_events.csv"
    "Time,EventId,Account,LogonId,SourceIp,LogonType`n$T 08:00:00,4624,jsmith,0x1111,10.9.9.9,2`n$T 08:05:00,4624,jsmith,0x2222,10.9.9.9,2" | Set-Content -LiteralPath $authCsv -Encoding UTF8
    "Serial,FriendlyName,LastWrite`nSN-OLD,Old Key,$T 07:00:00" | Set-Content -LiteralPath "$baseCsv\usb_devices.csv" -Encoding UTF8
    "AMServiceEnabled,AntispywareEnabled,RealTimeProtection,BehaviorMonitor,TamperProtection`nTrue,True,True,True,True" | Set-Content -LiteralPath "$baseCsv\defender_status.csv" -Encoding UTF8
    "{`"StartedUTC`": `"$T 07:00:00`"}" | Set-Content -LiteralPath (Join-Path $base 'case.json') -Encoding UTF8

    $script:caseCsv = @{
        'security_auth_events' = @(
            [pscustomobject]@{ Time = "$T 09:00:00"; EventId = '4624'; Account = 'jsmith'; LogonId = '0x3333'; SourceIp = '10.9.9.9'; LogonType = '2' }
            [pscustomobject]@{ Time = "$T 09:01:00"; EventId = '4624'; Account = 'jsmith'; LogonId = '0x4444'; SourceIp = '99.1.2.3'; LogonType = '10' }
            [pscustomobject]@{ Time = "$T 09:02:00"; EventId = '4624'; Account = 'newadmin'; LogonId = '0x5555'; SourceIp = '99.1.2.3'; LogonType = '2' }
        )
        'usb_devices' = @(
            [pscustomobject]@{ Serial = 'SN-OLD'; FriendlyName = 'Old Key'; LastWrite = "$T 07:00:00" }
            [pscustomobject]@{ Serial = 'SN-NEW'; FriendlyName = 'New Disk'; LastWrite = "$T 09:00:00" }
            [pscustomobject]@{ Serial = ''; FriendlyName = 'Serialless'; LastWrite = "$T 09:01:00" }
        )
        'defender_status' = @([pscustomobject]@{ AMServiceEnabled = 'True'; AntispywareEnabled = 'True'; RealTimeProtection = 'False'; BehaviorMonitor = 'True'; TamperProtection = 'True' })
    }
    $script:saved = @{}
    Invoke-DeltaCompare -Path $base
    $dn = @($script:saved['delta_new'])
    $acctNew = @($dn | Where-Object { "$($_.Type)" -eq 'NewAccountSourceIp' })
    Check 'T4.1 new account+source-IP pair -> one delta row per pair' ($acctNew.Count -eq 2 -and @($acctNew | Where-Object { "$($_.Item)" -eq 'jsmith' -and "$($_.Detail)" -match '99\.1\.2\.3' }).Count -eq 1)
    $usbNew = @($dn | Where-Object { "$($_.Type)" -eq 'NewUsbDevice' })
    Check 'T4.2 new USB serial -> delta row, serial-less skipped' ($usbNew.Count -eq 1 -and "$($usbNew[0].Item)" -eq 'SN-NEW' -and "$($usbNew[0].Detail)" -match 'New Disk')
    $defNew = @($dn | Where-Object { "$($_.Type)" -eq 'DefenderWeakened' })
    Check 'T4.3 RealTimeProtection flip -> DefenderWeakened delta row' ($defNew.Count -eq 1 -and "$($defNew[0].Detail)" -match 'RealTimeProtection')
    Check 'T4.4 known rows stay silent (jsmith/10.9.9.9 + SN-OLD absent)' (@($dn | Where-Object { "$($_.Type)" -eq 'NewAccountSourceIp' -and "$($_.Detail)" -match '10\.9\.9\.9' }).Count -eq 0 -and (@($dn | Where-Object { "$($_.Type)" -eq 'NewUsbDevice' -and "$($_.Item)" -eq 'SN-OLD' }).Count -eq 0))

    $script:caseCsv = @{}
    $script:saved = @{}
    Invoke-DeltaCompare -Path 'E:\definitely_missing_dir_v71'
    Check 'T4.5 missing baseline -> honest skip, no crash, no rows' ($script:saved.ContainsKey('delta_new') -eq $false)
}
Check 'T4.6 delta wiring: auth/usb/defender sources in Invoke-DeltaCompare' ($script:src -match "'security_auth_events'" -and $script:src -match "'usb_devices'" -and $script:src -match "'defender_status'")

Write-Host '== S5 analyst export pack ==' -ForegroundColor Cyan
$hasExport = $true
try { . ([ScriptBlock]::Create((Get-Fn 'New-ExportPack'))) } catch { $hasExport = $false }
if (-not $hasExport) { Check 'T5.0 New-ExportPack exists' $false } else {
    $script:caseCsv = @{
        'supertimeline' = @(
            [pscustomobject]@{ Timestamp = "$T 16:00:00"; Source = 'security_events'; Type = '4688'; Actor = 'jsmith'; Entity = 'implant.exe'; Detail = 'process created' }
            [pscustomobject]@{ Timestamp = "$T 17:30:00"; Source = 'beacon_candidates'; Type = 'beacon'; Actor = 'implant.exe'; Entity = 'implant.exe'; Detail = '9.9.9.9:80 every 60s' }
        )
        'hunt_findings' = @(
            [pscustomobject]@{ Found = "$T 10:00:00"; Rule = 'R64 LSASS dump'; Severity = 'high'; Entity = 'evil.exe'; Attck = 'T1003.001'; Evidence = 'lsass.dmp created'; EvidenceTime = "$T 09:59:00" }
            [pscustomobject]@{ Found = "$T 10:01:00"; Rule = 'R62 wrong parent'; Severity = 'medium'; Entity = 'svchost.exe'; Attck = 'T1036.005'; Evidence = 'parent outside System32'; EvidenceTime = "$T 10:00:30" }
            [pscustomobject]@{ Found = "$T 10:02:00"; Rule = 'R71 susp TLD'; Severity = 'info'; Entity = 'x.xyz'; Attck = 'T1071.004'; Evidence = 'abuse TLD'; EvidenceTime = "$T 10:02:00" }
        )
        'flash_ioc_hits' = @([pscustomobject]@{ Type = 'hash'; Indicator = 'deadbeef'; Where = 'amcache'; Application = 'implant.exe' })
        'loldrivers_hits' = @(
            [pscustomobject]@{ Status = 'malicious'; Name = 'evil.sys'; DisplayName = 'Evil Driver'; Path = 'C:\Windows\System32\drivers\evil.sys'; SHA256 = 'aa11' }
            [pscustomobject]@{ Status = 'vulnerable'; Name = 'old.sys'; DisplayName = 'Old Driver'; Path = 'C:\Windows\System32\drivers\old.sys'; SHA256 = 'bb22' }
        )
    }
    $expDir = Join-Path $env:TEMP "ophira_v71_exp_$PID"
    New-Item -ItemType Directory -Path $expDir -Force | Out-Null
    $script:CaseDir = $expDir
    $pack = New-ExportPack
    $l2t = @($pack.L2t)
    Check 'T5.1 l2t rows have the 17 classic l2t columns' ($l2t.Count -gt 0 -and @('date', 'time', 'tz', 'MACB', 'source', 'sourcetype', 'type', 'user', 'host', 'short', 'desc', 'version', 'filename', 'inode', 'notes', 'format', 'extra').Where({ -not ($l2t[0].PSObject.Properties.Name -contains $_) }).Count -eq 0)
    $r0 = $l2t[0]
    Check 'T5.2 supertimeline row mapped (date/time split, desc=Detail, user=Actor)' ("$($r0.date)" -eq $T -and "$($r0.time)" -eq '16:00:00' -and "$($r0.desc)" -match 'process created' -and "$($r0.user)" -eq 'jsmith')
    Check 'T5.3 both timeline rows exported' ($l2t.Count -eq 2)
    $ioc = @($pack.Ioc)
    $huntIoc = @($ioc | Where-Object { "$($_.Type)" -eq 'hunt' })
    Check 'T5.4 hunt findings high+medium in, info out' ($huntIoc.Count -eq 2 -and @($ioc | Where-Object { "$($_.Indicator)" -eq 'x.xyz' }).Count -eq 0)
    Check 'T5.5 hunt row fields (Indicator=Entity, Severity, Time=EvidenceTime)' (@($huntIoc | Where-Object { "$($_.Indicator)" -eq 'evil.exe' -and "$($_.Severity)" -eq 'high' -and "$($_.Time)" -eq "$T 09:59:00" }).Count -eq 1)
    $hitIoc = @($ioc | Where-Object { "$($_.Type)" -eq 'ioc_hit' })
    Check 'T5.6 flash_ioc_hits included' ($hitIoc.Count -eq 1 -and "$($hitIoc[0].Indicator)" -eq 'deadbeef')
    $lolIoc = @($ioc | Where-Object { "$($_.Type)" -eq 'loldriver' })
    Check 'T5.7 loldrivers: malicious->high, vulnerable->medium' ($lolIoc.Count -eq 2 -and @($lolIoc | Where-Object { "$($_.Severity)" -eq 'high' -and "$($_.Indicator)" -eq 'aa11' }).Count -eq 1 -and @($lolIoc | Where-Object { "$($_.Severity)" -eq 'medium' }).Count -eq 1)
    Check 'T5.8 files written to the case root' ((Test-Path (Join-Path $expDir 'l2t_timeline.csv')) -and (Test-Path (Join-Path $expDir 'ioc_package.csv')))
    Check 'T5.9 l2t file header is the classic 17-column list' (((Get-Content (Join-Path $expDir 'l2t_timeline.csv') -TotalCount 1) -replace '"', '') -match '^date,time,tz,MACB,source,sourcetype,type,user,host,short,desc,version,filename,inode,notes,format,extra$')
    $script:caseCsv = @{ 'supertimeline' = @() }
    $empty = New-ExportPack
    Check 'T5.10 empty supertimeline -> no crash, empty pack' (@($empty.L2t).Count -eq 0)
}
Check 'T5.11 wiring: regen step + case-root export names + report link' ($script:src -match "'export pack'" -and $script:src -match 'l2t_timeline\.csv' -and $script:src -match 'ioc_package\.csv' -and $script:src -match '(l2t_timeline\.csv.*Timeline Explorer|log2timeline-format)')

Write-Host '== T6 -Mode Delta (analyst compare) ==' -ForegroundColor Cyan
Check 'T6.1 Delta in the Mode ValidateSet' ($script:src -match "'Share', 'Delta', 'Help'|'SeedIocs', 'Share', 'Delta', 'Verify', 'Help'")
Check 'T6.2 dispatch case wires Invoke-DeltaMode' ($script:src -match "'Delta' \{ Invoke-DeltaMode")
$hasDeltaMode = $true
try { . ([ScriptBlock]::Create((Get-Fn 'Invoke-DeltaMode'))) } catch { $hasDeltaMode = $false }
if (-not $hasDeltaMode) { Check 'T6.0 Invoke-DeltaMode exists' $false } else {
    $script:deltaCalls = @()
    function Open-CaseSession { param([string]$Path) $null = $Path; $script:CaseDir = (Join-Path $env:TEMP "ophira_v71_dc_$PID"); return [pscustomobject]@{ Computer = 'DESKTOP-EX01'; StartedUTC = "$T 08:00:00"; Tool = 'test' } }
    function Invoke-DeltaCompare { param([string]$Path) $script:deltaCalls += $Path; return $true }
    function Get-CaseCsvPath { param([string]$Name) return "$Name.csv" }
    $base = Join-Path $env:TEMP "ophira_v71_base_$PID"
    $null = New-Item -ItemType Directory -Path $base -Force
    $ok = Invoke-DeltaMode -Path 'new-case' -Baseline $base
    Check 'T6.3 baseline passed through to the delta engine' ($ok -eq $true -and $script:deltaCalls.Count -eq 1 -and $script:deltaCalls[0] -eq $base)
    $miss = Invoke-DeltaMode -Path 'new-case' -Baseline 'E:\definitely_missing_v71'
    Check 'T6.4 missing baseline -> honest fail, engine not called' ($miss -eq $false -and $script:deltaCalls.Count -eq 1)
}

Write-Host ''
if ($script:fail -gt 0) { Write-Host "test_v71: $($script:fail) FAILURE(S)" -ForegroundColor Red; exit 1 } else { Write-Host 'test_v71: ALL PASS' -ForegroundColor Green }