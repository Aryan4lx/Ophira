# test_batch6.ps1 - startup/signature/JSON safety fixes:
#   PS7 PSModulePath leak normalization, Get-SignatureInfo failure = Unknown (not unsigned),
#   honest process-signature scoring evidence, true percent_unweighted, no-BOM JSON/NDJSON output.
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$src = Get-Content -LiteralPath (Join-Path $repo 'Ophira.ps1') -Raw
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
# ---- B6.1: PSModulePath normalization runs at startup and keeps 5.1 dirs first ----
Invoke-Expression (Get-Fn 'Initialize-PSModulePath')
$savedPath = $env:PSModulePath
try {
    $env:PSModulePath = 'C:\Users\jsmith\Documents\PowerShell\Modules;C:\Program Files\PowerShell\Modules;C:\Program Files\WindowsPowerShell\Modules;C:\Windows\system32\WindowsPowerShell\v1.0\Modules'
    Initialize-PSModulePath
    $parts = @($env:PSModulePath -split ';')
    Check 'B6.1a PS5.1 module dirs are first (Windows PowerShell modules) ' ($parts[0] -match 'WindowsPowerShell\\Modules$')
    Check 'B6.1b PS5.1 system module dir is second' ($parts[1] -match 'WindowsPowerShell\\v1\.0\\Modules$')
    Check 'B6.2 duplicate WindowsPowerShell path removed' (@($parts | Where-Object { $_ -match 'WindowsPowerShell\\Modules$' }).Count -eq 1)
    Check 'B6.3 PS7 paths preserved after 5.1 dirs' ($parts -contains 'C:\Program Files\PowerShell\Modules')
} finally { $env:PSModulePath = $savedPath }
Check 'B6.4 startup normalizes PSModulePath before TLS setup' ($src -match 'Initialize-PSModulePath\r?\ntry \{ \[Net\.ServicePointManager\]')
# ---- B6.5: Get-SignatureInfo failure is Unknown, never silent null/unsigned ----
Invoke-Expression (Get-Fn 'Get-SignatureInfo')
$tmpSig = Join-Path ([IO.Path]::GetTempPath()) ("ophira_b6_" + [guid]::NewGuid().ToString('N') + '.bin')
try {
    [IO.File]::WriteAllText($tmpSig, 'x')
    function Get-AuthenticodeSignature { param([string]$LiteralPath) throw 'module unavailable' }
    $sFail = Get-SignatureInfo -Path $tmpSig
    Check 'B6.5 signature lookup failure returns Unknown' ($null -ne $sFail -and "$($sFail.Status)" -eq 'Unknown')
    Check 'B6.6 missing file still returns null' ($null -eq (Get-SignatureInfo -Path ($tmpSig + '.missing')))
} finally {
    Remove-Item Function:\Get-AuthenticodeSignature -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $tmpSig -Force -ErrorAction SilentlyContinue
}
# ---- B6.7: process scoring no longer calls a valid-signed vendor binary unsigned ----
Check 'B6.7 NO-COMPANY no longer penalizes Valid/Unknown signatures' ($src.Contains("elseif (`$b.Flags -match 'NO-COMPANY' -and @('Valid', 'Unknown') -notcontains `$b.SigStatus)"))
Check 'B6.8 unsigned penalty only for NotSigned' ($src.Contains("if (`$b.SigStatus -eq 'NotSigned') { `$score += 2; `$evidence.Add('unsigned') }"))
Check 'B6.9 valid but untrusted signer labeled honestly' ($src.Contains('signed-untrusted-publisher:'))
Check 'B6.10 old combined unsigned/no-company condition removed' (-not $src.Contains("'NO-COMPANY' -or `$b.SigStatus -eq 'NotSigned'"))
Check 'B6.11 SMB summary no longer calls Credential Manager entries SMB creds' ($src.Contains('STORED CREDENTIALS:') -and -not $src.Contains('saved creds:'))
# ---- B6.12/13: findings JSON true unweighted percent + no BOM ----
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("ophira_b6j_" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null
try {
    $ScriptVersion = '7.2'; $Computer = 'LAB-HOST-01'; $Preset = 'Standard'
    $script:ClientName = 'Contoso Ltd'; $script:CurrentCaseID = 'INC-TEST-42'; $script:CurrentAnalyst = 'jsmith'; $script:HostRole = 'Workstation'
    function Import-CaseCsv { param([string]$Name) return @() }
    function Write-CaseLog { param([string]$Message, [string]$Color = 'Gray') }
    Invoke-Expression (Get-Fn 'New-FindingsJson')
    $script:Verdict = [pscustomobject]@{
        Level = 'NO EVIDENCE OF COMPROMISE'; LevelRank = 1; ConfidencePercent = 18; OwnerLine = 'x'
        Signals = @(); Caveats = @(); Coverage = @()
        CoverageSourcesCollected = 9; CoverageSourcesTotal = 42; CoveragePercentUnadjusted = 18
    }
    New-FindingsJson -CaseDir $tmp
    $fjPath = Join-Path $tmp 'ophira_findings.json'
    $b = [IO.File]::ReadAllBytes($fjPath)
    Check 'B6.12 findings JSON has no UTF-8 BOM' (-not ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF))
    $fj = Get-Content -LiteralPath $fjPath -Raw | ConvertFrom-Json
    Check 'B6.13 percent_unweighted = 9/42 = 21 (not weighted 18)' ("$($fj.coverage.percent_unweighted)" -eq '21' -and "$($fj.coverage.percent_weighted)" -eq '18')
    # ---- B6.14: SIEM ndjson no BOM and valid ----
    function Import-CaseCsv { param([string]$Name) if ($Name -eq 'flash_process_scored') { return @([pscustomobject]@{ Name = 'x.exe'; Verdict = 'LOW'; Score = '1' }) } return @() }
    $StartTime = Get-Date; $CaseDir = $tmp; $Computer = 'LAB-HOST-01'; $ScriptVersion = '7.2'; $script:CurrentCaseID = 'INC-TEST-42'; $script:Verdict = $null
    Invoke-Expression (Get-Fn 'New-SiemExport')
    New-SiemExport
    $siemPath = Join-Path $tmp 'siem_export.ndjson'
    $sb = [IO.File]::ReadAllBytes($siemPath)
    Check 'B6.14 SIEM ndjson has no UTF-8 BOM' (-not ($sb.Length -ge 3 -and $sb[0] -eq 0xEF -and $sb[1] -eq 0xBB -and $sb[2] -eq 0xBF))
    $srow = Get-Content -LiteralPath $siemPath -First 1 | ConvertFrom-Json
    Check 'B6.15 SIEM ndjson row parses' ("$($srow.kind)" -eq 'proc_verdict' -and "$($srow.name)" -eq 'x.exe')
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
Check 'B6.16 verdict.json/case.json writers use no-BOM WriteAllText' ($src.Contains("WriteAllText((Join-Path `$CaseDir 'verdict.json')") -and $src.Contains("WriteAllText((Join-Path `$CaseDir 'case.json')"))
Write-Host ("Batch6: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }
