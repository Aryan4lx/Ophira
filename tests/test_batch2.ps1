# test_batch2.ps1 - client-safety + deploy correctness:
#   redaction boundaries/collision-proof tokens, deploy arg validation, temp-dir uniqueness/cleanup,
#   embedded RULES JSON U+2028/U+2029 escaping.
$ErrorActionPreference = 'Stop'
$src = Get-Content (Join-Path $PSScriptRoot '..\Ophira.ps1') -Raw
$pass = 0; $fail = 0
function Check([string]$label, [bool]$ok) {
    if ($ok) { $script:pass++; Write-Host "  [ok] $label" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  [FAIL] $label" -ForegroundColor Red }
}
function Get-Fn([string]$name) {
    $m = [regex]::Match($src, "(?s)function $name \{.*?\r?\n\}")
    if (-not $m.Success) { throw "extract failed: $name" }
    return $m.Value
}

# ---- deploy arg validation ----
Invoke-Expression (Get-Fn 'Test-DeployArgSafe')
Check "deploy: valid CaseID accepted" (Test-DeployArgSafe 'INC-2026-042' 'CaseID')
Check "deploy: CaseID with quote rejected" (-not (Test-DeployArgSafe 'INC"; calc' 'CaseID'))
Check "deploy: CaseID with space rejected" (-not (Test-DeployArgSafe 'INC 2026' 'CaseID'))
Check "deploy: UNC SharePath accepted" (Test-DeployArgSafe '\\IR-SRV\collections$' 'SharePath')
Check "deploy: SharePath with quote rejected" (-not (Test-DeployArgSafe '\\SRV\share"; x' 'SharePath'))
Check "deploy: SharePath with subexpression rejected" (-not (Test-DeployArgSafe '\\SRV\$(calc)' 'SharePath'))
Check "deploy: empty arg accepted" (Test-DeployArgSafe '' 'SharePath')
$dep = Get-Fn 'Invoke-DeployMode'
Check "deploy: cmd build calls Test-DeployArgSafe for CaseID + SharePath" ($dep -match 'Test-DeployArgSafe \$caseID' -and $dep -match 'Test-DeployArgSafe \$sharePath')

# ---- redaction boundaries + collision-proof tokens ----
function Write-CaseLog { param([string]$Message, [string]$Color = 'Gray') }
function Import-CaseCsv { param([string]$Name) return @() }
Invoke-Expression (Get-Fn 'New-RedactedCopy')
$d = Join-Path ([IO.Path]::GetTempPath()) ("ophira_b2_" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $d | Out-Null
try {
    $ipA = '10.1.2.' + '9'; $ipB = '10.1.2.' + '90'
    $html = ('<html><body><p>admin signed in to Administrator on DC1 and DC10; fqdn DC1.corp; ip {0} and {1}; mac AA:BB:CC:DD:EE:FF</p><script>var x="admin";</script></body></html>' -f $ipA, $ipB)
    [IO.File]::WriteAllText((Join-Path $d 'report.html'), $html, (New-Object System.Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $d 'case.json'), '{"Computer":"DC1","Analyst":"admin"}', (New-Object System.Text.UTF8Encoding($false)))
    New-RedactedCopy -CaseDir $d
    $red = [IO.File]::ReadAllText((Join-Path $d 'report_redacted.html'))
    Check "redact: exact username 'admin' replaced with a USER token" ($red -match 'USER-1 signed in to Administrator')
    Check "redact: 'Administrator' NOT corrupted by 'admin'" ($red -match 'USER-1 signed in to Administrator')
    Check "redact: host DC1 tokenized in plain text; FQDN tokenized as one unit" ($red -match 'on HOST-1 and DC10' -and $red -match 'fqdn HOST-2;')
    Check "redact: DC10 NOT corrupted by DC1" ($red -match 'and DC10;')
    Check "redact: $ipB gets its own token (not corrupted by $ipA)" ($red -match 'ip IP-INT-1 and IP-INT-2;' -and $red -notmatch 'IP-INT-10')
    Check "redact: MAC tokenized" ($red -match 'MAC-1')
    Check "redact: JS string tokenized, report still closed" ($red -match 'var x="USER-1"' -and $red -match '</script></body></html>')
    Check "redact: no placeholder control chars leaked" ($red -notmatch '[\x01\x02]')
    Check "redact: map written" (Test-Path (Join-Path $d 'redact_map.csv'))
} finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }

# ---- embedded RULES JSON escapes U+2028/U+2029 ----
Check "report: RULES JSON escapes U+2028/U+2029" ($src.Contains(".Replace([string][char]0x2028, '\u2028').Replace([string][char]0x2029, '\u2029')"))

# ---- Open-CaseSession temp dirs: unique + cleaned ----
Invoke-Expression (Get-Fn 'Open-CaseSession')
Invoke-Expression (Get-Fn 'Clear-OpenCaseTemp')
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zd = Join-Path ([IO.Path]::GetTempPath()) ("ophira_b2z_" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $zd | Out-Null
$zp = "$zd.zip"
try {
    Set-Content -LiteralPath (Join-Path $zd 'case.json') -Value '{"Computer":"FIXTURE-BOX","CaseID":"C1","Analyst":"analyst"}' -Encoding UTF8
    [IO.Compression.ZipFile]::CreateFromDirectory($zd, $zp)
    $m1 = Open-CaseSession -Path $zp
    $d1 = $script:CaseDir
    $m2 = Open-CaseSession -Path $zp
    $d2 = $script:CaseDir
    Check "temp: two opens in the same second get distinct dirs" ($d1 -ne $d2 -and (Test-Path -LiteralPath $d1) -and (Test-Path -LiteralPath $d2))
    Check "temp: dir name carries pid + guid suffix (not HHmmss-only)" ((Split-Path -Leaf $d1) -match '^ophira_open_\d{6}_\d+_[0-9a-f]{8}$')
    $script:OpenCaseTmp = $d2
    Clear-OpenCaseTemp
    Check "temp: Clear-OpenCaseTemp removes every extracted dir and resets OpenCaseTmp" (-not (Test-Path -LiteralPath $d1) -and -not (Test-Path -LiteralPath $d2) -and $null -eq $script:OpenCaseTmp)
} finally {
    Remove-Item -LiteralPath $zd -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $zp -Force -ErrorAction SilentlyContinue
    if ($script:OpenCaseTmpDirs) { $script:OpenCaseTmpDirs.Clear() }
}

Write-Host ""
Write-Host "PASSED: $pass FAILED: $fail"
if ($fail -gt 0) { exit 1 }
exit 0
