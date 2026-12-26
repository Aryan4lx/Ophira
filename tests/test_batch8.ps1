# Batch 8: behavioral report escaping regression (hostile strings through the real renderer)
$ErrorActionPreference = 'Stop'
$repoScript = Join-Path (Split-Path -Parent $PSScriptRoot) 'Ophira.ps1'
$src = Get-Content -LiteralPath $repoScript -Raw
. (Join-Path $PSScriptRoot '_casehelpers.ps1')

$pass = 0; $fail = 0
function Check([string]$label, [bool]$ok) {
    if ($ok) { $script:pass++; Write-Host "  [ok] $label" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  [FAIL] $label" -ForegroundColor Red }
}

$defs = ''
foreach ($n in @('ConvertTo-HtmlEsc', 'ConvertTo-SafeInt', 'ConvertTo-SafeDbl', 'New-ClipCell', 'New-VtLink', 'Import-CaseCsv', 'Get-CompromiseVerdict', 'New-HtmlReport', 'Get-LvlRank', 'Split-TagList', 'Get-TacticLabel', 'Get-AttackTacticMap')) {
    $m = [regex]::Match($src, "(?s)function $n\b.*?\r?\n\}")
    if (-not $m.Success) { throw "extract failed: $n" }
    $defs += $m.Value + "`r`n"
}
Invoke-Expression $defs

$caseDir = Join-Path $env:TEMP ("ophira_b8_" + [guid]::NewGuid().ToString('N').Substring(0, 8))
$csvDir = Join-Path $caseDir 'csv'; $RawDir = Join-Path $caseDir 'raw'; $MemDir = Join-Path $caseDir 'mem'
New-Item -ItemType Directory -Path $csvDir, $RawDir, $MemDir -Force | Out-Null
$CsvDir = $csvDir; $CaseDir = $caseDir
$Computer = 'H1'; $LogHours = 168
$script:CurrentCaseID = 'B8'; $script:CurrentAnalyst = 'analyst'
$script:DeltaBaseline = $null
$IsAdmin = $true; $Sysmon = $true
$StartTime = Get-Date; $script:DeltaCount = 0; $script:ShareOk = $false
function Test-IsAdmin { $true }
function Write-CaseLog { param([string]$Message, [string]$Color = 'Gray') }

$titlePayload = 'Evil <img src=x onerror=alert(1)> "q" & ''a'''
$detailPayload = 'cmd: <script>alert(2)</script>'
[pscustomobject]@{
    Timestamp = '2026-09-25 08:00:00'; RuleTitle = $titlePayload; Level = 'high'
    Computer = 'H1'; Channel = 'Sec'; EventID = 4688; RecordID = 11
    Details = $detailPayload; ExtraFieldInfo = 'd'; RuleID = 'guid-r1'
} | Export-Csv -LiteralPath (Join-Path $csvDir 'hayabusa_timeline.csv') -NoTypeInformation -Encoding UTF8

$userPayload = 'u<svg onload=alert(3)>'
[pscustomobject]@{
    Application = 'C:\Users\u\evil.exe'; BytesSent = 2097152; BytesReceived = 1048576
    Rounds = 3; Users = $userPayload
} | Export-Csv -LiteralPath (Join-Path $csvDir 'srum_app_totals.csv') -NoTypeInformation -Encoding UTF8

foreach ($empty in @('beacon_candidates', 'yara_hits', 'flash_ioc_hits', 'ioc_hits_amcache', 'defender_threats', 'logging_gaps', 'security_bruteforce_candidates', 'execution_timeline', 'security_auth_summary', 'security_auth_events', 'autoruns_runkeys', 'scheduled_tasks_flagged', 'services_flagged', 'wmi_bindings', 'delta_new', 'flash_public_connections', 'flash_process_scored', 'ioc_hits_browser', 'posture', 'memory_malfind', 'prefetch_parsed', 'mft_recent', 'usn_write_bursts', 'dns_beacon_candidates', 'loldrivers_hits', 'ps_decoded_commands', 'certificates', 'asep_sweep')) {
    "# no entries" | Set-Content -LiteralPath (Join-Path $csvDir "$empty.csv") -Encoding UTF8
}

try {
    $script:Verdict = Get-CompromiseVerdict
    $null = New-HtmlReport
    $reportPath = Join-Path $caseDir 'report.html'
    $rendered = Get-Content -LiteralPath $reportPath -Raw

    $escTitle = 'Evil &lt;img src=x onerror=alert(1)&gt; &quot;q&quot; &amp; &#39;a&#39;'
    Check 'B8.1 sigma title rendered HTML-escaped' ($rendered.Contains($escTitle))
    Check 'B8.2 srum users rendered HTML-escaped' ($rendered.Contains('u&lt;svg onload=alert(3)&gt;'))
    Check 'B8.3 no raw img tag in report' ($rendered -notmatch '<img\b')
    Check 'B8.4 no raw script payload in report' ($rendered -notmatch '<script>\s*alert\(2\)')
    Check 'B8.5 no raw svg payload in report' ($rendered -notmatch '<svg\b')
    Check 'B8.6 RULES JSON escapes < in event details' ($rendered.Contains('\u003cscript'))
    $summaries = [regex]::Matches($rendered, '(?s)<details><summary>(.*?)</summary>')
    $interactive = @($summaries | Where-Object { $_.Groups[1].Value -match '<(a|button|input|select|textarea)\b' }).Count
    Check 'B8.7 no interactive element inside any summary' ($summaries.Count -gt 0 -and $interactive -eq 0)
    Check 'B8.8 per-rule CSV link is in body after summary' ($rendered -match '(?s)</summary>\s*<div class=''meta''>Per-rule CSV:')
    $bytes = [IO.File]::ReadAllBytes($reportPath)
    Check 'B8.9 report.html has no UTF-8 BOM' (-not ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF))
    Check 'B8.10 fleet/focus/vol JSON+HTML writers use no-BOM WriteAllText' ($src.Contains('[IO.File]::WriteAllText($fleetHtml, $fsb.ToString(), (New-Object System.Text.UTF8Encoding($false)))') -and $src.Contains('[IO.File]::WriteAllText((Join-Path $focusDir ''focus_report.html''), $h.ToString(), (New-Object System.Text.UTF8Encoding($false)))') -and $src.Contains('[IO.File]::WriteAllText((Join-Path $anDir "$pn.json"), $volJson, (New-Object System.Text.UTF8Encoding($false)))'))
} finally {
    Remove-Item -LiteralPath $caseDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host "Batch8: $pass passed, $fail failed"
if ($fail -gt 0) { exit 1 } else { exit 0 }
