# Test v7.0 expansion: ADIDNS zone audit (module 3.4 + hunt rule R77)
# House harness: extract module Run + New-HuntFindings, stub case CSVs, assert on findings/logs.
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

# ---- stubs + harness ----
$script:caseCsv = @{}
$script:saved = @{}
$script:logs = New-Object System.Collections.Generic.List[string]
function Import-CaseCsv { param([string]$Name) if ($script:caseCsv.ContainsKey($Name)) { return $script:caseCsv[$Name] } return @() }
function Save-Rows { param([string]$Name, $Rows) $script:saved[$Name] = @($Rows) }
function Write-CaseLog { param([string]$m) $script:logs.Add($m) }
function Get-KnownBadRegexes { return @('(?i)mimikatz') }
function Test-IsUserWritablePath { param([string]$Path) return $false }
$script:Verbosity = 2

Invoke-Expression (Get-Fn 'Get-InvariantDate')
Invoke-Expression (Get-Fn 'New-HuntFindings')

function Invoke-Hunt {
    New-HuntFindings | Out-Null
    return @($script:saved['hunt_findings'])
}

function Reset-Fixtures {
    foreach ($k in @('adidns_records', 'sysmon_registry', 'security_proc_events', 'sysmon_proc_create', 'powershell_events', 'dns_cache',
        'system_new_services', 'security_auth_events', 'sysmon_network', 'security_kerberos')) { $script:caseCsv[$k] = @() }
}

Write-Host '--- v7.0 expansion: ADIDNS (test_v401) ---'

# ================= module 3.4 exists + honest degrade =================
$m34 = [regex]::Match($script:src, "(?s)Id = '3\.4';.*?Run = \{(.*?)\r?\n        \} \}")
Check 'M-1 module 3.4 ADIDNS exists' $m34.Success
Check 'M-2 module saves adidns_records' ($m34.Success -and $m34.Value -match [regex]::Escape("Save-Rows -Name 'adidns_records'"))
Check 'M-3 module names the RootDSE partition walk' ($m34.Success -and $m34.Value -match 'rootDomainNamingContext')
if ($m34.Success) {
    $script:saved = @{}
    $script:logs.Clear()
    $ok = $true
    try { & ([ScriptBlock]::Create($m34.Groups[1].Value)) } catch { $ok = $false; Write-Host "  module threw: $($_.Exception.Message)" -ForegroundColor Red }
    Check 'M-4 module Run does not throw on workgroup host' $ok
    $onDomain = $false
    try { $onDomain = [bool](Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).PartOfDomain } catch { }
    if (-not $onDomain) {
        Check 'M-5 workgroup degrade leaves rows empty' (@($script:saved['adidns_records']).Count -eq 0)
        Check 'M-6 workgroup degrade logs an honest skip' (@($script:logs | Where-Object { $_ -match 'ADIDNS audit skipped|no dnsNode records|dnsNode record name' }).Count -ge 1)
    } else {
        Write-Host '  SKIP M-5/M-6: domain-joined host - LDAP may legitimately return rows (reviewer P3-4)' -ForegroundColor Yellow
    }
}

# ================= R77: ADIDNS poison records =================
Reset-Fixtures
$script:caseCsv['adidns_records'] = @(
    [pscustomobject]@{ Name = '*'; Partition = 'DomainDnsZones' }
    [pscustomobject]@{ Name = 'wpad'; Partition = 'DomainDnsZones' }
    [pscustomobject]@{ Name = 'globalblock'; Partition = 'DomainDnsZones' }   # defensive sinkhole: silent
    [pscustomobject]@{ Name = 'dc01'; Partition = 'DomainDnsZones' }          # normal record: silent
    [pscustomobject]@{ Name = ''; Partition = 'DomainDnsZones' }              # malformed row: silent
)
$script:logs.Clear()
$allF = Invoke-Hunt
$r77 = @($allF | Where-Object { "$($_.Rule)" -match 'ADIDNS' })
Check 'R77-1 wildcard record flagged high' (@($r77 | Where-Object { "$($_.Rule)" -eq 'ADIDNS wildcard record present' -and "$($_.Severity)" -eq 'high' }).Count -eq 1)
Check 'R77-2 wildcard attack tag T1584.002' (@($r77 | Where-Object { "$($_.Rule)" -eq 'ADIDNS wildcard record present' -and "$($_.Attck)" -eq 'T1584.002' }).Count -eq 1)
Check 'R77-3 wpad record flagged medium (T1557)' (@($r77 | Where-Object { "$($_.Rule)" -eq 'ADIDNS WPAD record present' -and "$($_.Severity)" -eq 'medium' -and "$($_.Attck)" -eq 'T1557' }).Count -eq 1)
Check 'R77-4 globalblock/normal/empty rows silent' (@($r77 | Where-Object { "$($_.Entity)" -eq '' -or "$($_.Rule)" -match 'globalblock|dc01' }).Count -eq 0)
Check 'R77-5 entity carries the partition' (@($r77 | Where-Object { "$($_.Entity)" -eq 'DomainDnsZones' }).Count -eq 2)
Check 'R77-6 trace line present' (@($script:logs | Where-Object { $_ -match 'R77 ADIDNS poison records' }).Count -ge 1)

# ================= empty/absent CSV honest zero =================
Reset-Fixtures
$script:logs.Clear()
$allF = Invoke-Hunt
Check 'R77-7 empty adidns_records -> no findings' (@($allF | Where-Object { "$($_.Rule)" -match 'ADIDNS' }).Count -eq 0)

# ================= integration pins =================
Check 'P-1 huntHi verdict whitelist carries ADIDNS wildcard' ($script:src -match '\|ADIDNS wildcard')
Check 'P-2 coverage row wired' ($script:src -match [regex]::Escape("Add-Cov 'ADIDNS zone audit"))
Check 'P-3 report desc entry present' ($script:src -match "'adidns_records'\s+=\s+'ADIDNS zone audit")
Check 'P-4 empty-state entry present' ($script:src -match "'adidns_records'\s+=\s+'no ADIDNS audit rows")

$m5 = [regex]::Match($script:src, "(?s)function Get-AttackTacticMap \{.*?\r?\n\}")
if ($m5.Success) { Invoke-Expression $m5.Value }
$tm = Get-AttackTacticMap
Check 'P-5 tactic map covers T1584.002 -> ResDevDev' ("$($tm['T1584.002'])" -eq 'ResDevDev')

Write-Host ''
if ($script:failN -gt 0) { Write-Host "test_v401: $($script:failN) FAILED ($($script:passN) passed)" -ForegroundColor Red; exit 1 }
Write-Host "test_v401: ALL PASS ($script:passN)" -ForegroundColor Green
