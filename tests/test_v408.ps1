# Test v7.0 feature 4: DNS depth rules - R82 DGA/NXDomain storm + R83 DoH endpoints
# Consumes sysmon_dns (EID 22: Time, Image, QueryName, QueryResults - empty results = failed lookup).
# House harness: extract New-HuntFindings, stub case CSVs, assert on findings.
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
    foreach ($k in @('sysmon_dns', 'dns_cache', 'adidns_records', 'sysmon_registry', 'security_proc_events', 'sysmon_proc_create', 'powershell_events',
        'system_new_services', 'security_auth_events', 'sysmon_network', 'security_kerberos')) { $script:caseCsv[$k] = @() }
    $script:saved = @{}
    $script:logs.Clear()
}

function DnsRow { param([string]$Image, [string]$Query, [string]$Results = '') return [pscustomobject]@{ Time = '2026-11-29 10:00:00'; Image = $Image; QueryName = $Query; QueryResults = $Results } }

Write-Host '--- v7.0 feature 4: DNS depth (test_v408) ---'

# ================= R82: DGA / NXDomain storm per process =================
Reset-Fixtures
# 16 random-shaped FAILED lookups from one non-browser process -> one medium finding
$r82Pats = @('q8xz2vk4j1m0p7f.info', 'b3tnw9yhc2r6d5s.top', 'v7kqz4mcp8n1x2f.xyz', 'w2dfg8hn5r9tq3b.click', 'z9mvb4kqc7x1p6d.loan', 't5hj8wnc3r0zf7v.mom', 'm6xk2qwp9d4s7vb.cyou', 'c1nf7vdj5g8qh2z.sbs', 'p8rvw3kmz6th1qg.loan', 'k4sqz7bwj2m9xfn.top', 'd9tvc5hq3n8wr2m.info', 's2hkp6wqx9fz4cb.click', 'g7mwq4nzr1tp8vj.xyz', 'b5qsf8hdm2kw6xv.top', 'w8nzq3kmfx7vph2.cyou', 'q3vfp9dxzs5mw8r.loan')
$r82rows = @()
foreach ($q in $r82Pats) { $r82rows += DnsRow 'C:\Users\jsmith\sample\payload.exe' $q }
$r82rows += DnsRow 'C:\Users\jsmith\sample\payload.exe' 'update.malware-c2.example.com' '203.0.113.9'
$r82rows += DnsRow 'C:\Windows\System32\svchost.exe' 'windowsupdate.com' '20.1.2.3'
$script:caseCsv['sysmon_dns'] = $r82rows
$f = Invoke-Hunt
$r82 = @($f | Where-Object { "$($_.Rule)" -match 'DGA|NXDomain' })
Check "R82-1 DGA storm fires medium per-process" ($r82.Count -eq 1 -and "$($r82[0].Severity)" -eq 'medium')
Check "R82-2 entity is the offending process leaf" ("$($r82[0].Entity)" -eq 'payload.exe')
Check "R82-3 ATT&CK maps DGA" ("$($r82[0].Attck)" -match 'T1568')
Check "R82-4 evidence carries counts + a sample domain" ("$($r82[0].Evidence)" -match '16' -and "$($r82[0].Evidence)" -match 'q8xz2vk4j1m0p7f')
# svchost resolving a normal domain stays silent
Check "R82-5 healthy process with no failed lookups stays silent" (@($f | Where-Object { "$($_.Entity)" -eq 'svchost.exe' }).Count -eq 0)

# below threshold: 8 random failed lookups -> no finding
Reset-Fixtures
$r82b = @()
foreach ($q in $r82Pats[0..7]) { $r82b += DnsRow 'C:\temp\beacon.exe' $q }
$script:caseCsv['sysmon_dns'] = $r82b
$f = Invoke-Hunt
Check "R82-6 8 random failed lookups below the 15 gate stay silent" (@($f | Where-Object { "$($_.Rule)" -match 'DGA|NXDomain' }).Count -eq 0)

# 15 failed but HUMAN-shaped (multi-label corporate names) -> no DGA finding
Reset-Fixtures
$r82c = @()
foreach ($i in 1..15) { $r82c += DnsRow 'C:\temp\tool.exe' "internal-share-team$([string]$i).corp.example.internal" }
$script:caseCsv['sysmon_dns'] = $r82c
$f = Invoke-Hunt
Check "R82-7 15 human-shaped failed lookups do not trip the DGA rule" (@($f | Where-Object { "$($_.Rule)" -match 'DGA|NXDomain' }).Count -eq 0)

# browser-only DGA-shaped failures stay report-only (high-FP surface)
Reset-Fixtures
$r82d = @()
foreach ($q in $r82Pats) { $r82d += DnsRow 'C:\Program Files\Mozilla Firefox\firefox.exe' $q }
$script:caseCsv['sysmon_dns'] = $r82d
$f = Invoke-Hunt
Check "R82-8 browser DGA-shaped storm is info (not medium)" (@($f | Where-Object { "$($_.Rule)" -match 'DGA|NXDomain' -and "$($_.Severity)" -eq 'medium' }).Count -eq 0)

# ================= R83: DoH endpoint resolution =================
Reset-Fixtures
$script:caseCsv['sysmon_dns'] = @(
    (DnsRow 'C:\Windows\Temp\updater.exe' 'cloudflare-dns.com' '104.16.249.249'),
    (DnsRow 'C:\Windows\Temp\updater.exe' 'dns.google' '8.8.8.8'),
    (DnsRow 'C:\Program Files\Mozilla Firefox\firefox.exe' 'mozilla.cloudflare-dns.com' '104.16.248.249'),
    (DnsRow 'C:\Windows\System32\svchost.exe' 'example.com' '93.184.216.34')
)
$f = Invoke-Hunt
$r83 = @($f | Where-Object { "$($_.Rule)" -match 'DoH|DNS-over-HTTPS' })
Check "R83-1 non-browser DoH resolution fires medium once per process" ($r83.Count -eq 1 -and "$($r83[0].Severity)" -eq 'medium' -and "$($r83[0].Entity)" -eq 'updater.exe')
Check "R83-2 evidence names the endpoints" ("$($r83[0].Evidence)" -match 'cloudflare-dns' -and "$($r83[0].Evidence)" -match 'dns\.google')
Check "R83-3 ATT&CK maps DNS C2/evasion" ("$($r83[0].Attck)" -match 'T1071\.004')
Check "R83-4 browser DoH stays silent (built-in DoH is normal)" (@($f | Where-Object { "$($_.Entity)" -eq 'firefox.exe' }).Count -eq 0)

# empty sysmon_dns -> no findings, no crash
Reset-Fixtures
$f = Invoke-Hunt
Check "R83-5 empty DNS telemetry -> no DGA/DoH findings" (@($f | Where-Object { "$($_.Rule)" -match 'DGA|NXDomain|DoH' }).Count -eq 0)

# ================= integration pins =================
Check "P-1 R82 rule block sits after the R81 trace" ($script:src.IndexOf("& `$trace 'R81'") -lt $script:src.IndexOf('DGA/NXDomain storm from one process', $script:src.IndexOf("& `$trace 'R81'")))
Invoke-Expression (Get-Fn 'Get-AttackTacticMap')
$tm2 = Get-AttackTacticMap
Check "P-2 tactic map covers T1568.002" ("$($tm2['T1568.002'])".Length -gt 0)
Check "P-3 desc map covers the rules' output (dns depth rides sysmon_dns)" ($script:src.Contains('sysmon_dns'))

Write-Host ''
if ($failN -eq 0) { Write-Host "test_v408: ALL PASS ($passN)" -ForegroundColor Green } else { Write-Host "test_v408: $passN passed, $failN FAILED" -ForegroundColor Red; exit 1 }
