# test_batch5.ps1 - worker rehydration drift guard + Open-CaseSession failure cleanup:
#   every helper a POOLED module Run block calls must be in $script:SharedFunctions
#   (module 8.10 called Convert-ToWinPath in a worker and failed in default Collect);
#   a corrupt zip must not leave a temp folder or a stale OpenCaseTmpDirs entry.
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

$shared = @{}
$sm = [regex]::Match($src, '(?s)\$script:SharedFunctions\s*=\s*@\((.*?)\r?\n\)')
foreach ($mm in [regex]::Matches($sm.Groups[1].Value, "'([A-Za-z0-9_-]+)'")) { $shared[$mm.Groups[1].Value] = $true }
$funcs = @{}
foreach ($mm in [regex]::Matches($src, '(?m)^function\s+([A-Za-z][A-Za-z0-9_-]+)')) { $funcs[$mm.Groups[1].Value] = $true }

Check 'B5.1 Convert-ToWinPath is in SharedFunctions (module 8.10 pooled fix)' ($shared.ContainsKey('Convert-ToWinPath'))
Check 'B5.6 report wraps Get-TimelineBuckets in @() (single bucket would unroll to scalar)' ($src.Contains('$tlBuckets = @(Get-TimelineBuckets -Times'))

$ids = [regex]::Matches($src, "Id\s*=\s*'(\d+\.\d+)'")
$missing = New-Object System.Collections.Generic.List[string]
for ($i = 0; $i -lt $ids.Count; $i++) {
    $id = $ids[$i].Groups[1].Value
    if ($id -like '1.*') { continue }  # VOLATILE phase A runs inline in the dispatcher scope
    $end = if ($i + 1 -lt $ids.Count) { $ids[$i + 1].Index } else { $src.Length }
    $seg = $src.Substring($ids[$i].Index, [Math]::Min($end - $ids[$i].Index, 60000))
    $rm = [regex]::Match($seg, 'Run\s*=\s*\{')
    if (-not $rm.Success) { continue }
    $depth = 1; $j = $rm.Index + $rm.Length
    while ($j -lt $seg.Length -and $depth -gt 0) {
        $ch = $seg[$j]
        if ($ch -eq '{') { $depth++ } elseif ($ch -eq '}') { $depth-- }
        $j++
    }
    $body = $seg.Substring($rm.Index + $rm.Length, $j - $rm.Index - $rm.Length - 1)
    $clean = [regex]::Replace($body, '(?m)#.*$', '')
    $clean = [regex]::Replace($clean, '"(?:[^"`]|`.)*"', '""')
    $clean = [regex]::Replace($clean, "'(?:[^']|'')*'", "''")
    foreach ($cm in [regex]::Matches($clean, '\b([A-Z][a-z]+-[A-Za-z0-9]+)\b')) {
        $fn = $cm.Groups[1].Value
        if ($fn -eq 'Write-CaseLog') { continue }   # worker preamble injects a local override
        if ($funcs.ContainsKey($fn) -and -not $shared.ContainsKey($fn)) {
            $tag = "$id -> $fn"
            if (-not $missing.Contains($tag)) { $missing.Add($tag) }
        }
    }
}
Check ("B5.2 every pooled module helper is worker-rehydrated (gaps: " + $(if ($missing.Count) { $missing -join ', ' } else { 'none' }) + ")") ($missing.Count -eq 0)

# corrupt zip -> null, no temp dir left, no stale OpenCaseTmpDirs entry
$script:OpenCaseTmpDirs = $null
$script:OpenCaseTmp = $null
Invoke-Expression (Get-Fn 'Open-CaseSession')
Invoke-Expression (Get-Fn 'Clear-OpenCaseTemp')
function Write-CaseLog { param([string]$Message, [string]$Color = 'Gray') }
$badZip = Join-Path ([IO.Path]::GetTempPath()) ("ophira_b5_" + [guid]::NewGuid().ToString('N') + ".zip")
try {
    [IO.File]::WriteAllText($badZip, 'this is not a zip archive')
    $tmpBase = [IO.Path]::GetTempPath()
    $before = @(Get-ChildItem -LiteralPath $tmpBase -Directory -Filter 'ophira_open_*' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    $res = Open-CaseSession -Path $badZip
    $after = @(Get-ChildItem -LiteralPath $tmpBase -Directory -Filter 'ophira_open_*' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    $leaked = @($after | Where-Object { $before -notcontains $_ })
    Check 'B5.3 corrupt zip returns null' ($null -eq $res)
    Check 'B5.4 corrupt zip leaves no extracted temp folder' ($leaked.Count -eq 0)
    Check 'B5.5 corrupt zip removes its stale OpenCaseTmpDirs entry' ($null -eq $script:OpenCaseTmpDirs -or $script:OpenCaseTmpDirs.Count -eq 0)
} finally {
    Remove-Item -LiteralPath $badZip -Force -ErrorAction SilentlyContinue
    if ($script:OpenCaseTmpDirs) { $script:OpenCaseTmpDirs.Clear() }
}

Write-Host ("Batch5: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }
