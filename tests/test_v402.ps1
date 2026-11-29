# Test v7.0 expansion: MOTW internet-origin shortcuts (module 5.6 + hunt rule R78)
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
function Test-IsUserWritablePath { param([string]$Path) $null = $Path; return $false }
$script:Verbosity = 2

Invoke-Expression (Get-Fn 'Get-InvariantDate')
Invoke-Expression (Get-Fn 'New-HuntFindings')

function Invoke-Hunt {
    New-HuntFindings | Out-Null
    return @($script:saved['hunt_findings'])
}

function Reset-Fixtures {
    foreach ($k in @('motw_shortcuts', 'adidns_records', 'sysmon_registry', 'security_proc_events', 'sysmon_proc_create', 'powershell_events', 'dns_cache',
        'system_new_services', 'security_auth_events', 'sysmon_network', 'security_kerberos')) { $script:caseCsv[$k] = @() }
}

Write-Host '--- v7.0 expansion: MOTW shortcuts (test_v402) ---'

# ================= module 5.6 exists + honest run =================
$m56 = [regex]::Match($script:src, "(?s)Id = '5\.6';.*?Run = \{(.*?)\r?\n        \} \}")
Check 'M-1 module 5.6 MOTW exists' $m56.Success
Check 'M-2 module saves motw_shortcuts' ($m56.Success -and $m56.Value -match [regex]::Escape("Save-Rows -Name 'motw_shortcuts'"))
Check 'M-3 module reads the Zone.Identifier ADS' ($m56.Success -and $m56.Value -match 'Zone\.Identifier')
if ($m56.Success) {
    $script:saved = @{}
    $script:logs.Clear()
    $ok = $true
    try { & ([ScriptBlock]::Create($m56.Groups[1].Value)) } catch { $ok = $false; Write-Host "  module threw: $($_.Exception.Message)" -ForegroundColor Red }
    Check 'M-4 module Run does not throw' $ok
    Check 'M-5 module logs an honest MOTW line' (@($script:logs | Where-Object { $_ -match 'MOTW' }).Count -ge 1)
    $schemaOk = $true
    foreach ($r in @($script:saved['motw_shortcuts'])) {
        foreach ($c in @('User', 'Path', 'Kind', 'MTime', 'ZoneId', 'HostUrl', 'ReferrerUrl', 'Target', 'Args')) {
            if (-not ($r.PSObject.Properties.Name -contains $c)) { $schemaOk = $false }
        }
    }
    Check 'M-6 saved rows carry the full schema' $schemaOk
}

# ================= R78: internet-origin shortcut rules =================
Reset-Fixtures
$script:caseCsv['motw_shortcuts'] = @(
    [pscustomobject]@{ User = 'jsmith'; Path = 'C:\Users\jsmith\Downloads\invoice.lnk'; Kind = 'lnk'; MTime = '2026-11-28 09:00:00'; ZoneId = '3'; HostUrl = 'http://phish.example/a'; ReferrerUrl = ''; Target = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; Args = '-nop -w hidden -enc SQBFAFgA' }
    [pscustomobject]@{ User = 'jsmith'; Path = 'C:\Users\jsmith\Desktop\report.lnk'; Kind = 'lnk'; MTime = '2026-11-28 09:05:00'; ZoneId = '3'; HostUrl = 'http://docs.example/b'; ReferrerUrl = ''; Target = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; Args = '' }
    [pscustomobject]@{ User = 'jsmith'; Path = 'C:\Users\jsmith\Downloads\tool.lnk'; Kind = 'lnk'; MTime = '2026-11-28 09:10:00'; ZoneId = ''; HostUrl = ''; ReferrerUrl = ''; Target = 'C:\Windows\System32\cmd.exe'; Args = '/c powershell -enc AA' }
    [pscustomobject]@{ User = 'jsmith'; Path = 'C:\Users\jsmith\Downloads\readme.url'; Kind = 'url'; MTime = '2026-11-28 09:15:00'; ZoneId = '3'; HostUrl = 'http://cdn.example/c'; ReferrerUrl = ''; Target = 'http://cdn.example/pay.hta'; Args = '' }
    [pscustomobject]@{ User = 'jsmith'; Path = 'C:\Users\jsmith\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\upd.lnk'; Kind = 'lnk'; MTime = '2026-11-28 09:20:00'; ZoneId = '4'; HostUrl = 'http://x.example/d'; ReferrerUrl = ''; Target = 'C:\Windows\System32\wscript.exe'; Args = 'C:\Users\jsmith\Downloads\s.vbs' }
    [pscustomobject]@{ User = 'jsmith'; Path = 'C:\Users\jsmith\Downloads\intranet.lnk'; Kind = 'lnk'; MTime = '2026-11-28 09:25:00'; ZoneId = '1'; HostUrl = ''; ReferrerUrl = ''; Target = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; Args = '-enc BB' }
    [pscustomobject]@{ User = 'jsmith'; Path = 'C:\Users\jsmith\Downloads\page.url'; Kind = 'url'; MTime = '2026-11-28 09:30:00'; ZoneId = '3'; HostUrl = 'http://ok.example/e'; ReferrerUrl = ''; Target = 'http://ok.example/page.html'; Args = '' }
)
$script:logs.Clear()
$allF = Invoke-Hunt
$r78 = @($allF | Where-Object { "$($_.Rule)" -match 'Internet-origin' })
Check 'R78-1 MOTW lnk launching interpreter with args = high' (@($r78 | Where-Object { "$($_.Rule)" -eq 'Internet-origin shortcut launching an interpreter' -and "$($_.Severity)" -eq 'high' -and "$($_.Evidence)" -match 'invoice\.lnk' }).Count -eq 1)
Check 'R78-2 invoice finding carries T1566.001' (@($r78 | Where-Object { "$($_.Rule)" -eq 'Internet-origin shortcut launching an interpreter' -and "$($_.Attck)" -eq 'T1566.001' -and "$($_.Evidence)" -match 'invoice\.lnk' }).Count -eq 1)
Check 'R78-3 MOTW interpreter without args = medium variant' (@($r78 | Where-Object { "$($_.Rule)" -eq 'Internet-origin interpreter shortcut without arguments' -and "$($_.Severity)" -eq 'medium' }).Count -eq 1)
Check 'R78-4 no-MOTW lnk targeting cmd stays silent' (@($r78 | Where-Object { "$($_.Entity)" -eq 'jsmith' -and "$($_.Evidence)" -match 'tool\.lnk' }).Count -eq 0)
Check 'R78-5 MOTW .url onto script payload = medium' (@($r78 | Where-Object { "$($_.Rule)" -eq 'Internet-origin .url pointing at script payload' -and "$($_.Severity)" -eq 'medium' -and "$($_.Attck)" -eq 'T1566.001' }).Count -eq 1)
Check 'R78-6 restricted-zone Startup lnk = medium T1547.009' (@($r78 | Where-Object { "$($_.Rule)" -eq 'Internet-origin shortcut in Startup folder' -and "$($_.Severity)" -eq 'medium' -and "$($_.Attck)" -eq 'T1547.009' }).Count -eq 1)
Check 'R78-7 Startup row also fires its interpreter rule (wscript + args)' (@($r78 | Where-Object { "$($_.Rule)" -eq 'Internet-origin shortcut launching an interpreter' -and "$($_.Evidence)" -match 'upd\.lnk' }).Count -eq 1)
Check 'R78-8 intranet zone (1) stays silent' (@($r78 | Where-Object { "$($_.Evidence)" -match 'intranet\.lnk' }).Count -eq 0)
Check 'R78-9 benign .url to html stays silent' (@($r78 | Where-Object { "$($_.Evidence)" -match 'page\.url' }).Count -eq 0)
Check 'R78-10 trace line present' (@($script:logs | Where-Object { $_ -match 'R78 Internet-origin shortcuts' }).Count -ge 1)

Reset-Fixtures
$script:logs.Clear()
$allF2 = Invoke-Hunt
Check 'R78-11 empty motw_shortcuts -> no findings' (@($allF2 | Where-Object { "$($_.Rule)" -match 'Internet-origin' }).Count -eq 0)

# ================= integration pins =================
$script:src = Get-Content (Join-Path $PSScriptRoot '..\Ophira.ps1') -Raw
Check 'P-1 huntHi verdict whitelist carries the interpreter rule' ($script:src -match '\|Internet-origin shortcut launching an interpreter')
Check 'P-2 coverage row wired' ($script:src -match "Add-Cov 'Internet-origin shortcut audit \(MOTW \.url/\.lnk\)' \(Test-CaseCsv 'motw_shortcuts'\) 2")
Check 'P-3 report desc entry present' ($script:src -match "'motw_shortcuts'\s+= 'Internet-origin shortcut audit")
Check 'P-4 empty-state entry present' ($script:src -match "'motw_shortcuts'\s+= 'no \.url/\.lnk rows")
$m5 = [regex]::Match($script:src, "(?s)function Get-AttackTacticMap \{(.*?)\r?\n\}")
if ($m5.Success) { Invoke-Expression ("function Get-AttackTacticMap {" + $m5.Groups[1].Value + "}") }
$tm = Get-AttackTacticMap
Check 'P-5 tactic map covers T1547.009 -> Persis' ("$($tm['T1547.009'])" -eq 'Persis')

Write-Host ''
Write-Host "test_v402: $(if ($script:failN -eq 0) { 'ALL PASS' } else { "FAILED $($script:failN)" }) ($($script:passN))"
if ($script:failN -gt 0) { exit 1 }
