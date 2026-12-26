# test_sha256.ps1 - Get-Sha256Hex works with no PowerShell module autoload (Get-FileHash
# vanishes under PS 5.1 when a pwsh 7 PSModulePath leaks in).
$ErrorActionPreference = 'Stop'
$src = Get-Content (Join-Path $PSScriptRoot '..\Ophira.ps1') -Raw
$pass = 0; $fail = 0
function Check([string]$label, [bool]$ok) {
    if ($ok) { $script:pass++; Write-Host "  [ok] $label" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  [FAIL] $label" -ForegroundColor Red }
}
$m = [regex]::Match($src, "(?s)function Get-Sha256Hex \{.*?\r?\n\}")
Check "Get-Sha256Hex extractable (column-0 closing brace)" $m.Success
if ($m.Success) { Invoke-Expression $m.Value }

$f = Join-Path ([IO.Path]::GetTempPath()) ("ophira_sha_" + [guid]::NewGuid().ToString('N') + '.bin')
try {
    [IO.File]::WriteAllText($f, 'abc', (New-Object System.Text.UTF8Encoding($false)))
    $oldPath = $env:PSModulePath
    $env:PSModulePath = Join-Path $env:TEMP 'nonexistent_ps_modules'
    try {
        $h = Get-Sha256Hex -LiteralPath $f
    } finally { $env:PSModulePath = $oldPath }
    Check "SHA256 of 'abc' matches the known vector (uppercase hex)" ($h -eq 'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD')
    Check "missing file throws (callers' try/catch owns the fallback)" ($(try { Get-Sha256Hex -LiteralPath "$f.missing"; $false } catch { $true }))
} finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
Check "Get-Sha256Hex is in SharedFunctions (module workers rehydrate it)" ($src -match "(?s)\`$script:SharedFunctions = @\(.*?'Get-Sha256Hex'")

Write-Host ""
Write-Host "PASSED: $pass FAILED: $fail"
if ($fail -gt 0) { exit 1 }
exit 0
