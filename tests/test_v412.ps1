# Test v7.0 round 2: R84 - service install (7045) following a remote network logon (4624 T3)
# psexec-style lateral deployment: the operator's T3 logon lands, the service appears minutes
# later. Joins system_new_services (7045) against security_auth_events (4624 LogonType 3).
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

Write-Host '--- v7.0 round 2: R84 remote service deployment join (test_v412) ---'

# ---- harness (house pattern from test_v401) ----
$script:saved = @{}
$script:logs = New-Object System.Collections.Generic.List[string]
$script:caseCsv = @{}
$script:Verbosity = 2
$script:CaseLogPath = Join-Path $env:TEMP 'v412_case.log'
function Save-Rows { param([string]$Name, [object]$Rows) $script:saved[$Name] = @($Rows) }
function Write-CaseLog { param([string]$Message, [string]$Color = 'Gray') $null = $Color; $script:logs.Add($Message) }
function Import-CaseCsv { param([string]$Name) if ($script:caseCsv.ContainsKey($Name)) { return @($script:caseCsv[$Name]) }; return @() }
function Get-KnownBadRegexes { return @('(?i)mimikatz') }
function Invoke-NativeTool { return @{ ExitCode = 1; StdOut = ''; StdErr = '' } }
Invoke-Expression (Get-Fn 'Get-InvariantDate')   # R84 timestamp joins depend on it

function Invoke-Hunt {
    $script:saved = @{}
    $script:logs = New-Object System.Collections.Generic.List[string]
    Invoke-Expression (Get-Fn 'New-HuntFindings')   # Get-Fn already includes the function{} wrapper - wrapping again would only define, never run
    New-HuntFindings | Out-Null
    return @($script:saved['hunt_findings'])
}

function Reset-Fixtures { param([object]$Services, [object]$Auth)
    $script:caseCsv = @{ 'system_new_services' = @($Services); 'security_auth_events' = @($Auth) }
}

$base = Get-Date '2026-11-15 09:00'

# Scenario 1: psexec-style deploy - T3 logon 08:58 from 10.9.8.7, service installed 09:00
Reset-Fixtures `
    -Services @(
        [pscustomobject]@{ Time = '2026-11-15 09:00:00'; Service = 'svcassist'; Binary = 'C:\Windows\TEMP\svcassist.exe'; Type = 'NewService'; Acct = 'LocalSystem' },
        [pscustomobject]@{ Time = '2026-11-15 09:10:00'; Service = 'orphan';   Binary = 'C:\Windows\orphan.exe'; Type = 'NewService'; Acct = 'LocalSystem' },
        [pscustomobject]@{ Time = '2026-11-15 09:20:00'; Service = 'loopsvc';  Binary = 'C:\Windows\loopsvc.exe'; Type = 'NewService'; Acct = 'LocalSystem' },
        [pscustomobject]@{ Time = '2026-11-15 09:30:00'; Service = 'oldsvc';    Binary = 'C:\Windows\oldsvc.exe'; Type = 'NewService'; Acct = 'LocalSystem' }
    ) `
    -Auth @(
        [pscustomobject]@{ Time = '2026-11-15 08:58:00'; EventId = 4624; Account = 'admin1'; AccountDomain = 'CORP'; SubjectAccount = 'admin1'; SourceIp = '10.9.8.7'; LogonType = '3'; LogonId = '0x1234'; TargetSid = 'S-1-5-21-1-1001' },
        [pscustomobject]@{ Time = '2026-11-15 09:18:00'; EventId = 4624; Account = 'admin1'; AccountDomain = 'CORP'; SubjectAccount = 'admin1'; SourceIp = '127.0.0.1'; LogonType = '3'; LogonId = '0x1235'; TargetSid = 'S-1-5-21-1-1001' },
        [pscustomobject]@{ Time = '2026-11-15 09:12:00'; EventId = 4624; Account = 'admin1'; AccountDomain = 'CORP'; SubjectAccount = 'admin1'; SourceIp = '-'; LogonType = '3'; LogonId = '0x1236'; TargetSid = 'S-1-5-21-1-1001' },
        [pscustomobject]@{ Time = '2026-11-15 08:10:00'; EventId = 4624; Account = 'admin1'; AccountDomain = 'CORP'; SubjectAccount = 'admin1'; SourceIp = '10.9.8.7'; LogonType = '3'; LogonId = '0x1237'; TargetSid = 'S-1-5-21-1-1001' }
    )
$r = Invoke-Hunt
$fired = @($r | Where-Object { $_.Rule -match 'remote' })
Check 'R84-1 fires exactly once on the deploy pattern' (@($fired).Count -eq 1)
Check 'R84-2 entity is the installed service' ("$($fired[0].Entity)" -eq 'svcassist')
Check 'R84-3 evidence names source IP + account' ("$($fired[0].Evidence)" -match '10\.9\.8\.7' -and "$($fired[0].Evidence)" -match 'admin1')
Check 'R84-4 attack tag T1569.002' ("$($fired[0].Attck)" -eq 'T1569.002')
Check 'R84-5 JIp carries the source for fleet ties' ("$($fired[0].JIp)" -eq '10.9.8.7')
Check 'R84-6 medium severity' ("$($fired[0].Severity)" -eq 'medium')
$allRules = @($r | Where-Object { $_.Entity -in @('orphan', 'loopsvc', 'oldsvc') -and $_.Rule -match 'remote' })
Check 'R84-7 no fire without usable preceding T3 logon' (@($allRules).Count -eq 0)
Check 'R84-8 trace logged' (@($script:logs | Where-Object { $_ -match 'R84' }).Count -gt 0)

# Scenario 2: clean case - no services, no crash, no finding
Reset-Fixtures -Services @() -Auth @()
$r2 = Invoke-Hunt
Check 'R84-9 empty inputs honest' (@($r2 | Where-Object { $_.Rule -match 'remote' }).Count -eq 0)

# Scenario 3: logon AFTER install does not count
Reset-Fixtures `
    -Services @([pscustomobject]@{ Time = '2026-11-15 09:00:00'; Service = 'early'; Binary = 'C:\e.exe'; Type = 'NewService'; Acct = 'LocalSystem' }) `
    -Auth @([pscustomobject]@{ Time = '2026-11-15 09:05:00'; EventId = 4624; Account = 'admin1'; AccountDomain = 'CORP'; SubjectAccount = 'admin1'; SourceIp = '10.9.8.9'; LogonType = '3'; LogonId = '0x99'; TargetSid = 'S-1-5-21-1-2' })
$r3 = Invoke-Hunt
Check 'R84-10 later logon does not precede install' (@($r3 | Where-Object { $_.Rule -match 'remote' }).Count -eq 0)

# ---- wiring pins ----
Check 'P1 map entry T1569.002 exists' ($script:src.Contains("'T1569.002'"))
Check 'P2 rule placed after R83 trace' ($script:src.IndexOf("& `$trace 'R83'") -lt $script:src.IndexOf('remote service deployment'))
Check 'P3 coverage row registered' ($script:src.Contains('Service-install / remote-logon correlation'))
Check 'P4 desc + emptyWhy rows for system_new_services join' ($script:src.Contains('7045 + 4624-T3'))

Write-Host ''
if ($failN -eq 0) { Write-Host "test_v412: ALL PASS ($passN)" -ForegroundColor Green } else { Write-Host "test_v412: $passN passed, $failN FAILED" -ForegroundColor Red; exit 1 }
