# Test v7.0 expansion: Kerberos per-account lateral sweep (hunt rule R79)
# House harness: extract New-HuntFindings, stub case CSVs, assert on findings/logs.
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
$script:Verbosity = 2

Invoke-Expression (Get-Fn 'Get-InvariantDate')
Invoke-Expression (Get-Fn 'New-HuntFindings')

function Invoke-Hunt {
    New-HuntFindings | Out-Null
    return @($script:saved['hunt_findings'])
}

function Reset-Fixtures {
    foreach ($k in @('security_kerberos', 'motw_shortcuts', 'adidns_records', 'sysmon_registry', 'security_proc_events', 'sysmon_proc_create', 'powershell_events', 'dns_cache',
        'system_new_services', 'security_auth_events', 'sysmon_network')) { $script:caseCsv[$k] = @() }
}

function New-Tgs { param([string]$Account, [string]$Service, [string]$Time, [string]$Status = '0x0')
    [pscustomobject]@{ Time = $Time; EventId = '4769'; Account = $Account; Service = $Service; IpAddress = '10.0.0.9'; PreAuth = ''; Status = $Status; TicketEnc = '0x12'; Workstation = '' }
}

Write-Host '--- v7.0 expansion: per-account SPN sweep (test_v403) ---'

# ================= R79 =================
Reset-Fixtures
$kb = @()
# jsmith: 16 distinct SPNs inside a 10-min window -> fires
0..15 | ForEach-Object { $kb += New-Tgs 'jsmith' "cifs/host$_.corp.local" "2026-11-28 09:0$([int][math]::Floor($_ / 10)):$('{0:d2}' -f ($_ % 60))" }
# jsmith2: only 14 distinct -> below the gate, silent
0..13 | ForEach-Object { $kb += New-Tgs 'jsmith2' "cifs/host$_.corp.local" "2026-11-28 09:00:$('{0:d2}' -f $_)" }
# jsmith3: 16 distinct but spread over 3 hours -> every 15-min window is narrow, silent
0..15 | ForEach-Object { $kb += New-Tgs 'jsmith3' "cifs/host$_.corp.local" "2026-11-28 $('{0:d2}' -f (9 + [int][math]::Floor($_ / 6))):00:00" }
# PC01$ machine account with wide fan-out -> excluded by design
0..15 | ForEach-Object { $kb += New-Tgs 'CORP\PC01$' "cifs/host$_.corp.local" "2026-11-28 09:00:00" }
# krbtgt -> excluded
0..15 | ForEach-Object { $kb += New-Tgs 'krbtgt' "cifs/host$_.corp.local" "2026-11-28 09:00:00" }
# failed tickets -> excluded
0..15 | ForEach-Object { $kb += New-Tgs 'jsmith4' "cifs/host$_.corp.local" "2026-11-28 09:00:00" '0xC0000064' }
# domain-qualified sweep account -> fires, entity carries the short name
0..16 | ForEach-Object { $kb += New-Tgs 'CORP\svc-sweep' "cifs/host$_.corp.local" "2026-11-28 10:00:$('{0:d2}' -f $_)" }
$script:caseCsv['security_kerberos'] = $kb
$script:logs.Clear()
$allF = Invoke-Hunt
$r79 = @($allF | Where-Object { "$($_.Rule)" -eq 'Per-account SPN sweep (wide ticket fan-out)' })

Check 'R79-1 jsmith 16-SPN burst fires' (@($r79 | Where-Object { "$($_.Entity)" -eq 'jsmith' }).Count -eq 1)
Check 'R79-2 finding is medium with T1550.002' (@($r79 | Where-Object { "$($_.Entity)" -eq 'jsmith' -and "$($_.Severity)" -eq 'medium' -and "$($_.Attck)" -eq 'T1550.002' }).Count -eq 1)
Check 'R79-3 below-gate account (14 SPNs) silent' (@($r79 | Where-Object { "$($_.Entity)" -eq 'jsmith2' }).Count -eq 0)
Check 'R79-4 wide but time-spread account silent' (@($r79 | Where-Object { "$($_.Entity)" -eq 'jsmith3' }).Count -eq 0)
Check 'R79-5 machine account ($ suffix) silent' (@($r79 | Where-Object { "$($_.Evidence)" -match 'PC01' }).Count -eq 0)
Check 'R79-6 krbtgt silent' (@($r79 | Where-Object { "$($_.Entity)" -eq 'krbtgt' }).Count -eq 0)
Check 'R79-7 failed-ticket-only account silent' (@($r79 | Where-Object { "$($_.Entity)" -eq 'jsmith4' }).Count -eq 0)
Check 'R79-8 domain-qualified account fires with short entity' (@($r79 | Where-Object { "$($_.Entity)" -eq 'svc-sweep' }).Count -eq 1)
Check 'R79-9 evidence names the window breadth' (@($r79 | Where-Object { "$($_.Evidence)" -match '16 distinct services' }).Count -ge 1)
Check 'R79-10 trace line present' (@($script:logs | Where-Object { $_ -match 'R79 Per-account SPN sweep' }).Count -ge 1)

# perf-guard pin (reviewer P2-2): cheap overall-distinct pre-check must precede the quadratic walk
$i79loop = $script:src.IndexOf('foreach ($r79k in @($r79By.Keys))')
$i79uniq = $script:src.IndexOf('Sort-Object -Unique', $i79loop)
$i79walk = $script:src.IndexOf('for ($r79i = 0; $r79i -lt $r79ev.Count', $i79loop)
Check 'R79-12 distinct-Svc pre-check precedes the quadratic walk' ($i79loop -ge 0 -and $i79uniq -gt $i79loop -and $i79walk -gt $i79uniq)

Reset-Fixtures
$script:logs.Clear()
$allF2 = Invoke-Hunt
Check 'R79-11 empty kerberos -> no findings' (@($allF2 | Where-Object { "$($_.Rule)" -eq 'Per-account SPN sweep (wide ticket fan-out)' }).Count -eq 0)

Write-Host ''
Write-Host "test_v403: $(if ($script:failN -eq 0) { 'ALL PASS' } else { "FAILED $($script:failN)" }) ($($script:passN))"
if ($script:failN -gt 0) { exit 1 }
