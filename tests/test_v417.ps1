# Test 417: -Mode Verify - chain-of-custody manifest drift check (Get-ManifestDrift + Invoke-VerifyMode)
# Red-green for v7.0: parse New-CaseManifest rows, re-hash, report changed/missing/extra.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$script:fail = 0; $script:pass = 0
$script:src = Get-Content (Join-Path $PSScriptRoot '..\Ophira.ps1') -Raw

function Get-Fn([string]$name) {
    $m = [regex]::Match($script:src, "(?s)function $name \{.*?\r?\n\}")
    if (-not $m.Success) { throw "function $name not found" }
    return $m.Value
}
function Check([string]$name, [bool]$ok) {
    if ($ok) { $script:pass++; Write-Host ("  PASS  {0}" -f $name) -ForegroundColor Green }
    else { $script:fail++; Write-Host ("  FAIL  {0}" -f $name) -ForegroundColor Red }
}

# ---- fixture dir with a manifest in the exact New-CaseManifest row format ----
function New-ManifestFixture {
    $d = Join-Path ([IO.Path]::GetTempPath()) ("ophira_v417_" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $d | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $d 'csv') -Force | Out-Null
    $files = @{
        'case.json'        = '{"Computer":"FIXTURE-BOX"}'
        'csv\leads.csv'    = 'Rule,Entity' + [Environment]::NewLine + 'A,B'
        'report.html'      = '<html>fixture report</html>'
    }
    $rows = New-Object System.Collections.Generic.List[string]
    foreach ($k in ($files.Keys | Sort-Object)) {
        $p = Join-Path $d $k
        $dir = Split-Path $p -Parent
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        [IO.File]::WriteAllText($p, $files[$k], (New-Object System.Text.UTF8Encoding($false)))
        $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
        $rows.Add(("{0,-70} {1,12} {2}" -f $k, (Get-Item -LiteralPath $p).Length, $h))
    }
    $mf = New-Object System.Collections.Generic.List[string]
    $mf.Add('Ophira v7.0 manifest'); $mf.Add('')
    foreach ($rw in $rows) { $mf.Add($rw) }
    [IO.File]::WriteAllLines((Join-Path $d 'manifest.txt'), $mf.ToArray(), (New-Object System.Text.UTF8Encoding($false)))
    return $d
}
function Remove-Fixture([string]$d) { if ($d -and (Test-Path $d)) { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue } }

# load the unit under test (may not exist yet - RED phase)
$hasFn = $script:src -match 'function Get-ManifestDrift \{'
if ($hasFn) {
    Invoke-Expression (Get-Fn 'Get-ManifestDrift')
}

Write-Host ""
Write-Host "== unit: Get-ManifestDrift ==" -ForegroundColor Cyan
if ($hasFn) {
    # V1: all ok
    $d = New-ManifestFixture
    try {
        $r = Get-ManifestDrift -ManifestPath (Join-Path $d 'manifest.txt') -BaseDir $d
        Check 'V1 ok case: 3 rows total' ($r.Total -eq 3)
        Check 'V1 ok case: 3 ok, 0 changed, 0 missing' ($r.Ok -eq 3 -and $r.Changed -eq 0 -and $r.Missing -eq 0)
        Check 'V1 ok case: Extra 0 (manifest itself excluded)' ($r.Extra -eq 0)
    } finally { Remove-Fixture $d }

    # V2: changed file
    $d = New-ManifestFixture
    try {
        [IO.File]::WriteAllText((Join-Path $d 'report.html'), '<html>TAMPERED</html>', (New-Object System.Text.UTF8Encoding($false)))
        $r = Get-ManifestDrift -ManifestPath (Join-Path $d 'manifest.txt') -BaseDir $d
        Check 'V2 tampered file: Changed 1' ($r.Changed -eq 1 -and $r.Ok -eq 2)
        $row = @($r.Rows | Where-Object { $_.Rel -eq 'report.html' })[0]
        Check 'V2 tampered row status names the file' ($null -ne $row -and "$($row.Status)" -match 'changed')
    } finally { Remove-Fixture $d }

    # V3: missing file
    $d = New-ManifestFixture
    try {
        Remove-Item -LiteralPath (Join-Path $d 'csv\leads.csv') -Force
        $r = Get-ManifestDrift -ManifestPath (Join-Path $d 'manifest.txt') -BaseDir $d
        Check 'V3 deleted file: Missing 1' ($r.Missing -eq 1 -and $r.Ok -eq 2)
    } finally { Remove-Fixture $d }

    # V4: extra file on disk (not in manifest, not manifest.txt/zip)
    $d = New-ManifestFixture
    try {
        [IO.File]::WriteAllText((Join-Path $d 'analyst_notes.txt'), 'added later', (New-Object System.Text.UTF8Encoding($false)))
        $r = Get-ManifestDrift -ManifestPath (Join-Path $d 'manifest.txt') -BaseDir $d
        Check 'V4 extra file counted' ($r.Extra -eq 1)
    } finally { Remove-Fixture $d }

    # V5: no manifest -> Total 0 (honest empty)
    $d = New-ManifestFixture
    try {
        Remove-Item -LiteralPath (Join-Path $d 'manifest.txt') -Force
        $r = Get-ManifestDrift -ManifestPath (Join-Path $d 'manifest.txt') -BaseDir $d
        Check 'V5 missing manifest: Total 0' ($r.Total -eq 0)
    } finally { Remove-Fixture $d }

    # V6: PACKAGE SHA256 zip check
    $d = New-ManifestFixture
    try {
        $zipName = 'OPHIRA_FIXTURE-BOX_20261202_120000.zip'
        $zp = Join-Path $d $zipName
        [IO.File]::WriteAllText($zp, 'PK-fixture-zip-bytes', (New-Object System.Text.UTF8Encoding($false)))
        $zh = (Get-FileHash -LiteralPath $zp -Algorithm SHA256).Hash
        Add-Content -LiteralPath (Join-Path $d 'manifest.txt') -Encoding UTF8 -Value ""
        Add-Content -LiteralPath (Join-Path $d 'manifest.txt') -Encoding UTF8 -Value "PACKAGE SHA256 ($zipName): $zh"
        Add-Content -LiteralPath (Join-Path $d 'manifest.txt') -Encoding UTF8 -Value "MEMORY SHA256 (memory.raw): $(('A' * 64))"
        Add-Content -LiteralPath (Join-Path $d 'manifest.txt') -Encoding UTF8 -Value "UPLOADED TO: \\share\cases at 2026-12-02 12:00:00"
        $r = Get-ManifestDrift -ManifestPath (Join-Path $d 'manifest.txt') -BaseDir $d
        Check 'V6 zip hash matches: ZipOk true' ($null -ne $r.ZipOk -and $r.ZipOk)
        Check 'V6 MEMORY/UPLOADED lines not parsed as rows' ($r.Total -eq 3)
    } finally { Remove-Fixture $d }

    # V6b: zip hash mismatch
    $d = New-ManifestFixture
    try {
        $zipName = 'OPHIRA_FIXTURE-BOX_20261202_120000.zip'
        $zp = Join-Path $d $zipName
        [IO.File]::WriteAllText($zp, 'PK-fixture-zip-bytes', (New-Object System.Text.UTF8Encoding($false)))
        Add-Content -LiteralPath (Join-Path $d 'manifest.txt') -Encoding UTF8 -Value ""
        Add-Content -LiteralPath (Join-Path $d 'manifest.txt') -Encoding UTF8 -Value "PACKAGE SHA256 ($zipName): $(('B' * 64))"
        $r = Get-ManifestDrift -ManifestPath (Join-Path $d 'manifest.txt') -BaseDir $d
        Check 'V6b zip hash mismatch: ZipOk false' ($null -ne $r.ZipOk -and -not $r.ZipOk)
    } finally { Remove-Fixture $d }
} else {
    Check 'RED: Get-ManifestDrift not implemented yet' $true
}

Write-Host ""
Write-Host "== wiring ==" -ForegroundColor Cyan
Check 'W1 dispatch: Verify arm routes -VerifyPath' ($script:src -match [regex]::Escape("'Verify' { Invoke-VerifyMode -Path `$VerifyPath"))
Check 'W2 param: [string]$VerifyPath declared' ($script:src -match '\[string\]\$VerifyPath')
Check 'W3 Get-ManifestDrift defined before Invoke-VerifyMode' (($script:src.IndexOf('function Get-ManifestDrift')) -lt ($script:src.IndexOf('function Invoke-VerifyMode')))
Check 'W4 Invoke-VerifyMode adopts the case via Open-CaseSession' (($script:src.IndexOf('function Invoke-VerifyMode')) -ge 0 -and $script:src -match '(?s)function Invoke-VerifyMode \{.*?Open-CaseSession')

Write-Host ""
$suite = if ($script:src -match 'function Get-ManifestDrift \{') { 'test_v417' } else { 'test_v417 (RED phase)' }
Write-Host ("{0}: {1} passed, {2} failed" -f $suite, $script:pass, $script:fail) -ForegroundColor $(if ($script:fail) { 'Red' } else { 'Green' })
$code = 0; if ($script:fail) { $code = 1 }
exit $code
