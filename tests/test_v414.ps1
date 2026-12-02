# test_v414.ps1 - R86 hosts-file tamper + New-HostsEntries producer (v7.0)
# The hosts file is raw-copied since v1 but never parsed: AV-domain blockers
# (T1562.001) and redirects (T1565.001) live there. Producer is analyst-side -
# parses raw\net\hosts.txt from EXISTING cases (retroactive), prefers an
# endpoint-supplied hosts_entries.csv if a future collector adds one.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$script:src = Get-Content (Join-Path $here '..\Ophira.ps1') -Raw

$script:passN = 0; $script:failN = 0
function Check([string]$Name, [bool]$Ok) {
    if ($Ok) { $script:passN++; Write-Host "  PASS  $Name" }
    else { $script:failN++; Write-Host "  FAIL  $Name" -ForegroundColor Red }
}
function Get-Fn([string]$n) {
    if ($script:src -notmatch "(?s)function $n \{.*?\r?\n\}") { throw "extract failed: $n" }
    return $Matches[0]
}

# ---- harness (test_v412 lessons: every missing stub aborts the hunt silently) ----
$script:caseCsv = @{}
$script:logs = New-Object System.Collections.Generic.List[string]
$script:Verbosity = 2
function Import-CaseCsv { param([string]$Name) if ($script:caseCsv.ContainsKey($Name)) { return @($script:caseCsv[$Name]) }; return @() }
function Test-CaseCsv { param([string]$Name) $script:caseCsv.ContainsKey($Name) -and @($script:caseCsv[$Name]).Count -gt 0 }
function Save-Rows { param([string]$Name, $Rows) $script:caseCsv[$Name] = @($Rows) }
function Write-CaseLog { param([string]$Message, [string]$Color = 'Gray') $null = $Color; $script:logs.Add($Message) }
function Get-KnownBadRegexes { return @('(?i)mimikatz') }
function Test-IsUserWritablePath { param([string]$Path) $null = $Path; return $false }
Invoke-Expression (Get-Fn 'Get-InvariantDate')
Invoke-Expression (Get-Fn 'New-HuntFindings')

$script:haveProd = $true
try { Invoke-Expression (Get-Fn 'New-HostsEntries') } catch { $script:haveProd = $false }

$tmp = Join-Path $env:TEMP ("ophira_v414_" + [guid]::NewGuid().ToString('N').Substring(0, 8))
$RawDir = Join-Path $tmp 'raw'
New-Item -ItemType Directory -Path (Join-Path $RawDir 'net') -Force | Out-Null

# ================= producer =================
$hostsBody = @'
# Copyright (c) 1993-2009 Microsoft Corp.
127.0.0.1 localhost
::1 localhost ip6-localhost
# blocked by malware
0.0.0.0 virustotal.com # blocked by malware
10.9.8.7 evil.example evil2.example
192.168.5.5 intra.example # split-horizon pin
'@
Set-Content -LiteralPath (Join-Path $RawDir 'net\hosts.txt') -Value $hostsBody -Encoding UTF8
if ($script:haveProd) {
    $script:caseCsv.Clear(); $script:logs.Clear()
    $rows = @(New-HostsEntries)
    Check 'H1: parses raw hosts.txt -> 4 non-default rows' ($rows.Count -eq 4)
    Check 'H1b: blocker row kept with inline comment as Note' ((@($rows | Where-Object { $_.Host -eq 'virustotal.com' -and $_.Ip -eq '0.0.0.0' -and $_.Note -eq 'blocked by malware' })).Count -eq 1)
    Check 'H1c: defaults (127.0.0.1 localhost, ::1 ip6-localhost) skipped' ((@($rows | Where-Object { $_.Host -match '^(localhost|ip6-localhost)$' })).Count -eq 0)
    Check 'H1d: producer saved hosts_entries' ($script:caseCsv.ContainsKey('hosts_entries'))
    Check 'H1e: multi-hostname line yields both names' ((@($rows | Where-Object { $_.Host -match '^evil2?\.example$' })).Count -eq 2)

    Set-Content -LiteralPath (Join-Path $RawDir 'net\hosts.txt') -Value "127.0.0.1 localhost`r`n::1 localhost`r`n" -Encoding UTF8
    $script:caseCsv.Clear()
    $rows2 = @(New-HostsEntries)
    Check 'H2: default-only hosts file -> empty rows' ($rows2.Count -eq 0)

    $script:caseCsv.Clear()
    Remove-Item -LiteralPath (Join-Path $RawDir 'net\hosts.txt') -Force
    $rows3 = @(New-HostsEntries)
    Check 'H3: no raw copy, no csv -> empty, no crash' ($rows3.Count -eq 0)
} else {
    Check 'P-0: New-HostsEntries extractable+runnable' $false
    Check 'H1 parses raw' $false; Check 'H2 default-only empty' $false; Check 'H3 absent honest' $false
}

# ================= rule R86 =================
function Invoke-Hunt { New-HuntFindings | Out-Null; return @($script:caseCsv['hunt_findings']) }

$script:caseCsv.Clear(); $script:logs.Clear()
$script:caseCsv['hosts_entries'] = @(
    [pscustomobject]@{ Ip = '0.0.0.0'; Host = 'virustotal.com'; Note = '' },
    [pscustomobject]@{ Ip = '10.9.8.7'; Host = 'evil.example'; Note = '' }
)
$fired = Invoke-Hunt
$r1 = @($fired | Where-Object { $_.Rule -eq 'Hosts file blocks security domains' })
Check 'R1: security-domain block fires' ($r1.Count -eq 1)
Check 'R1b: high severity' (@($r1 | Where-Object { $_.Severity -eq 'high' }).Count -eq 1)
Check 'R1c: T1562.001' (@($r1 | Where-Object { "$($_.Attck)" -match 'T1562' }).Count -eq 1)
$r2 = @($fired | Where-Object { $_.Rule -eq 'Hosts file redirects a domain' })
Check 'R2: non-loopback redirect fires' ($r2.Count -eq 1)
Check 'R2b: medium severity + T1565' (@($r2 | Where-Object { $_.Severity -eq 'medium' -and "$($_.Attck)" -match 'T1565' }).Count -eq 1)
Check 'R4: trace logged' (@($script:logs | Where-Object { $_ -match 'R86' }).Count -ge 1)

$script:caseCsv.Clear(); $script:logs.Clear()
$script:caseCsv['hosts_entries'] = @(, [pscustomobject]@{ Ip = '127.0.0.1'; Host = 'localhost'; Note = '' })
$fired2 = Invoke-Hunt
Check 'R3: default entry silent' ((@($fired2 | Where-Object { "$($_.Rule)" -match 'Hosts file' })).Count -eq 0)

$script:caseCsv.Clear(); $script:logs.Clear()
$fired3 = Invoke-Hunt
Check 'R5: empty case honest (no crash, no hosts findings)' ((@($fired3 | Where-Object { "$($_.Rule)" -match 'Hosts file' })).Count -eq 0)

# ================= wiring =================
$stepH = $script:src.IndexOf("rgStep 'hosts entries'")
$stepF = $script:src.IndexOf("rgStep 'hunt findings'")
Check 'W1: producer regen step before hunt findings' ($stepH -ge 0 -and $stepF -gt $stepH)
Check 'W2: T1565.001 mapped to Impact' ($script:src.Contains("'T1565.001' = 'Impact'"))
try {
    Invoke-Expression (Get-Fn 'Get-AttackStageMap')
    $sm = @(Get-AttackStageMap)
    $imp = @($sm | Where-Object { $_.Stage -eq 'Impact' })
    Check 'W3: Impact stage exists and covers the redirect rule' ($imp.Count -eq 1 -and "$($imp[0].Pat)" -match 'Hosts file redirects')
    $de = @($sm | Where-Object { $_.Stage -eq 'Defense evasion' })
    Check 'W3b: Defense evasion covers the blocker rule' ($de.Count -eq 1 -and "$($de[0].Pat)" -match 'Hosts file blocks')
} catch { Check 'W3: stage map' $false; Check 'W3b' $false }
Check 'W4: huntHi whitelist admits the blocker rule' ($script:src -match 'Hosts file blocks security domains\|')
Check 'W5: coverage row present' ($script:src.Contains('Hosts-file audit'))
Check 'W6: desc + emptyWhy entries present' ($script:src -match "'hosts_entries'\s+= 'Hosts")
Check 'W7: report section present' ($script:src.Contains('Hosts file (non-default entries)'))

Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
Write-Host ''
Write-Host ("test_v414: $($script:passN) passed, $($script:failN) failed")
if ($script:failN -gt 0) { exit 1 } else { exit 0 }
