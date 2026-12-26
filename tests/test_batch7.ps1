# test_batch7.ps1 - supply-chain pin helpers, report escaping, summary a11y, structural test window, hot loops.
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
Invoke-Expression (Get-Fn 'Get-Sha256Hex')
Invoke-Expression (Get-Fn 'Read-ToolPins')
Invoke-Expression (Get-Fn 'Test-ToolPinHash')
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("ophira_b7_" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null
try {
    $asset = Join-Path $tmp 'winpmem.exe'
    [IO.File]::WriteAllText($asset, 'abc')
    $hashAbc = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    $pinsFile = Join-Path $tmp 'tool_pins.txt'
    [IO.File]::WriteAllLines($pinsFile, @(
        '# comment',
        ('  WinPMem = ' + $hashAbc.ToUpper()),
        'short=1234',
        'bad line'
    ))
    $pins = Read-ToolPins -PinsFile $pinsFile
    Check 'B7.1 pins parsed, name lowercased' ($pins.ContainsKey('winpmem') -and $pins['winpmem'] -eq $hashAbc)
    Check 'B7.2 comments/short/bad lines ignored' ($pins.Count -eq 1)
    $receipt = Join-Path $tmp 'tool_receipts.txt'
    $ok = Test-ToolPinHash -Name 'WinPMem' -AssetFile $asset -Pins $pins -ReceiptFile $receipt
    Check 'B7.3 matching pin accepted' ($ok -eq $true)
    Check 'B7.4 receipt records name|file|hash|date' ((Test-Path -LiteralPath $receipt) -and ((Get-Content -LiteralPath $receipt -Raw) -match [regex]::Escape("WinPMem|winpmem.exe|$hashAbc|")))
    $receiptMiss = Join-Path $tmp 'receipt_miss.txt'
    $badPins = @{ winpmem = ('0' * 64) }
    $ok2 = Test-ToolPinHash -Name 'winpmem' -AssetFile $asset -Pins $badPins -ReceiptFile $receiptMiss
    Check 'B7.5 mismatching pin refused' ($ok2 -eq $false)
    Check 'B7.6 mismatch writes no receipt' (-not (Test-Path -LiteralPath $receiptMiss))
    $receiptFree = Join-Path $tmp 'receipt_free.txt'
    $ok3 = Test-ToolPinHash -Name 'other' -AssetFile $asset -Pins $pins -ReceiptFile $receiptFree
    Check 'B7.7 unpinned asset accepted and recorded' ($ok3 -eq $true -and (Test-Path -LiteralPath $receiptFree))
    $ok4 = Test-ToolPinHash -Name 'winpmem' -AssetFile (Join-Path $tmp 'missing.bin') -Pins $pins -ReceiptFile $receiptFree
    Check 'B7.8 missing asset tolerated (legacy behavior)' ($ok4 -eq $true)
    Check 'B7.9 Setup calls extracted helpers, old inline guard gone' ($src.Contains('Read-ToolPins -PinsFile $pinsFile') -and $src.Contains('Test-ToolPinHash -Name $t.Name') -and -not $src.Contains('$confirmTool = {'))
    Check 'B7.10 pins sample shipped and Setup notes missing pins' ((Test-Path -LiteralPath (Join-Path $repo 'tools\tool_pins.txt.sample')) -and $src.Contains('tool_pins.txt not found'))
    # ---- report escaping + summary a11y ----
    $report = [regex]::Match($src, "(?s)function New-HtmlReport \{.*?\r?\n\}").Value
    Check 'B7.11 report escapes Sigma technique and artifact fields' ($report.Contains('<td><b>$(ConvertTo-HtmlEsc $g.Tech)</b></td>') -and $report.Contains('filter MitreTags = $(ConvertTo-HtmlEsc $g.Tech)') -and $report.Contains('<td>$(ConvertTo-HtmlEsc $s6.Users)</td>'))
    Check 'B7.12 suppressed/folded rule summaries escaped' ($report.Contains('$supTxt = (@($sigmaSuppressed.GetEnumerator()') -and $report.Contains('(ConvertTo-HtmlEsc $supTxt)') -and $report.Contains('(ConvertTo-HtmlEsc $foldTxt)'))
    Check 'B7.13 no case-file/VT link inside any one-line summary' (-not ($report -match '<details><summary>[^\r\n]*?(ConvertTo-CaseFileLink|New-VtLink)[^\r\n]*?</summary>'))
    Check 'B7.14 Sigma per-rule link still rendered right below summary' ($report.Contains('<div class=''meta''>Per-rule CSV: $(ConvertTo-CaseFileLink $csvFull $csvLink)</div>'))
    Check 'B7.15 report.html written without BOM' ($report.Contains('[IO.File]::WriteAllText($reportPath, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))'))
    Check 'B7.16 fleet technique links escaped' ($src.Contains('<a target=''_blank'' href=''$(ConvertTo-HtmlEsc $href)''>$(ConvertTo-HtmlEsc $k)</a>'))
    # ---- hot loops use List[object] instead of += ----
    Check 'B7.17 Sysmon EID 3/22/7 loops and IOC hits use List[object].Add' (($src.Contains('$net = New-Object System.Collections.Generic.List[object]')) -and ($src.Contains('$img = New-Object System.Collections.Generic.List[object]')) -and ($src.Contains('$hh = New-Object System.Collections.Generic.List[object]')) -and ($src.Contains('$dns = New-Object System.Collections.Generic.List[object]')))
    # ---- test_v267 structural report-region extraction (no line-number window) ----
    $t267 = Get-Content -LiteralPath (Join-Path $repo 'tests\test_v267.ps1') -Raw
    Check 'B7.18 test_v267 extracts New-HtmlReport structurally' ($t267.Contains("^function New-HtmlReport \{") -and -not ($t267 -match '\$lines4\[\d+\.\.\d+\]'))
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host ("Batch7: {0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }
