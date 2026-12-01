# test_v405.ps1 - v7.0 entry-point story builder (New-EntryPointStory)
# Story: for each downloaded-and-executed file (R4 exec semantics), capture the DELIVERY
# narrative: download URL+host, browser visits in the 15-min pre-download window, search
# terms in the same window, MOTW origin (R78 collector), and which exec sources saw it.
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File tests\test_v405.ps1
$ErrorActionPreference = 'Stop'
$pass = 0; $fail = 0
function Ok($cond, $name) {
    if ($cond) { $script:pass++; Write-Host ("  ok   {0}" -f $name) 'Green' }
    else { $script:fail++; Write-Host ("  FAIL {0}" -f $name) 'Red' }
}
$src = Get-Content (Join-Path $PSScriptRoot '..\Ophira.ps1') -Raw

function Get-Fn([string]$name) {
    $m = [regex]::Match($src, "(?s)function $name \{.*?\r?\n\}")
    if (-not $m.Success) { throw "cannot extract $name" }
    return $m.Value
}

# ---------- fixture (privacy-clean: jsmith / DESKTOP-EX01 / example domains) ----------
$script:csvs = @{
    'browser_downloads' = @(
        [pscustomobject]@{ TargetFilePath = 'C:\Users\jsmith\Downloads\invoice_reader.hta'; DownloadURL = 'https://cdn.badbrokers.example/files/invoice_reader.hta'; StartDateTime = '2026-03-10 09:12:00' }
        [pscustomobject]@{ TargetFilePath = 'C:\Users\jsmith\Downloads\setup_pack.msi'; DownloadURL = 'https://tools.vendor.example/setup_pack.msi'; StartDateTime = '2026-03-10 10:00:00' }   # never executed
        [pscustomobject]@{ TargetFilePath = 'C:\Users\jsmith\AppData\Local\Temp\notes.txt'; DownloadURL = 'https://share.example/notes.txt'; StartDateTime = '2026-03-10 09:30:00' }              # not an executable kind
    )
    'browser_history' = @(
        [pscustomobject]@{ URL = 'https://mail.partner-webmail.example/u/jsmith'; URLTitle = 'Secure message portal'; LastVisitDateTime = '2026-03-10 09:05:00' }
        [pscustomobject]@{ URL = 'https://mail.partner-webmail.example/u/2'; URLTitle = 'Secure message portal'; LastVisitDateTime = '2026-03-10 09:08:00' }
        [pscustomobject]@{ URL = 'https://news.example/'; URLTitle = 'News'; LastVisitDateTime = '2026-03-09 20:00:00' }
    )
    'browser_searches' = @(
        [pscustomobject]@{ KeywordSearchTerm = 'invoice reader hta'; LastVisitDateTime = '2026-03-10 09:03:00' }
        [pscustomobject]@{ KeywordSearchTerm = 'weather today'; LastVisitDateTime = '2026-03-09 19:00:00' }
    )
    'motw_shortcuts' = @(
        [pscustomobject]@{ User = 'jsmith'; Path = 'C:\Users\jsmith\Downloads\invoice_reader.hta'; Kind = 'url'; ZoneId = 3; HostUrl = 'http://cdn.badbrokers.example/files/invoice_reader.hta'; ReferrerUrl = 'https://mail.partner-webmail.example/u/jsmith'; Target = 'http://cdn.badbrokers.example/files/invoice_reader.hta' }
    )
    'amcache' = @( [pscustomobject]@{ Path = 'C:\Users\jsmith\Downloads\invoice_reader.hta' } )
    'execution_timeline' = @( [pscustomobject]@{ FullPath = 'C:\USERS\JSMITH\DOWNLOADS\INVOICE_READER.HTA' } )
}
function Import-CaseCsv { param($n) if ($script:csvs.ContainsKey($n)) { return @($script:csvs[$n]) }; return @() }
$script:saved = @()
function Save-Rows { param([string]$Name, $Rows) $script:saved += [pscustomobject]@{ Name = $Name; Rows = @($Rows) } }
$script:logs = New-Object System.Collections.Generic.List[string]
function Write-CaseLog { param([string]$Message, [string]$Color = 'Gray', [switch]$NoConsole) $null = $NoConsole; $null = $Color; $script:logs.Add($Message) }

# ---------- T1: extraction ----------
Write-Host '--- T1 extraction ---'
$gid = Get-Fn 'Get-InvariantDate'
$eps = Get-Fn 'New-EntryPointStory'
Ok ($gid -and $eps) 'T1-1: both functions extractable'
try { Invoke-Expression "$gid`r`n$eps"; Ok $true 'T1-2: functions define clean' } catch { Ok $false "T1-2: functions define clean ($($_.Exception.Message))" }

# ---------- T2: story content ----------
Write-Host '--- T2 story rows ---'
try { $null = New-EntryPointStory } catch { Ok $false "New-EntryPointStory runs ($($_.Exception.Message))"; return }
$sRow = $script:saved | Where-Object { $_.Name -eq 'entry_point' } | Select-Object -First 1
Ok ($null -ne $sRow) 'T2-1: Save-Rows entry_point called'
$rp = @($sRow.Rows)
Ok ($rp.Count -eq 1) "T2-2: exactly 1 story row (got $($rp.Count))"
if ($rp.Count -lt 1) { return }
$r = $rp[0]
Ok ("$($r.File)" -eq 'invoice_reader.hta') "T2-3: File leaf ($($r.File))"
Ok ("$($r.UrlHost)" -eq 'cdn.badbrokers.example') "T2-4: UrlHost ($($r.UrlHost))"
Ok ("$($r.ReferredFrom)" -match 'partner-webmail\.example') "T2-5: in-window referring visit captured ($($r.ReferredFrom))"
Ok ("$($r.ReferredFrom)" -notmatch 'news\.example') "T2-6: out-of-window visit excluded ($($r.ReferredFrom))"
Ok ("$($r.SearchTerms)" -match 'invoice reader hta') "T2-7: in-window search captured ($($r.SearchTerms))"
Ok ("$($r.SearchTerms)" -notmatch 'weather') "T2-8: out-of-window search excluded ($($r.SearchTerms))"
Ok ("$($r.MotwOrigin)" -match 'badbrokers\.example') "T2-9: MOTW origin captured ($($r.MotwOrigin))"
Ok ("$($r.ExecutedVia)" -match 'amcache' -and "$($r.ExecutedVia)" -match 'execution_timeline') "T2-10: both exec sources named ($($r.ExecutedVia))"
Ok ("$($r.Story)" -match 'visited') "T2-11: story narrative present ($($r.Story))"
Ok (($script:logs | Where-Object { "$_" -match 'entry point' }).Count -ge 1) 'T2-12: console log line'
$leaks = @($rp | Where-Object { "$($_.File)" -match 'setup_pack|notes\.txt' })
Ok ($leaks.Count -eq 0) 'T2-13: non-executed / non-executable downloads excluded'

# ---------- T3: no data degrades honestly ----------
Write-Host '--- T3 empty case ---'
$script:csvs['browser_downloads'] = @()
$script:saved = @()
try { New-EntryPointStory; Ok $true 'T3-1: empty downloads no crash' } catch { Ok $false "T3-1: empty downloads no crash ($($_.Exception.Message))" }
Ok ($script:saved.Count -eq 0 -or (@($script:saved | Where-Object { $_.Name -eq 'entry_point' } | ForEach-Object { @($_.Rows).Count }) -join '') -eq '0') 'T3-2: no story rows when nothing matched'

# ---------- T4: integration pins ----------
Write-Host '--- T4 integration pins ---'
Ok ($src.Contains("& `$rgStep 'entry point' 'New-EntryPointStory'")) 'T4-1: registered in Invoke-RegenerateOutputs'
Ok ($src -match "'entry_point'\s*=\s*") 'T4-2: desc map entry'
Ok ($src -match "'entry_point'\s*=.*see parse_needed") 'T4-3: emptyWhy entry'

Write-Host ''
Write-Host ("RESULT {0} pass, {1} fail" -f $pass, $fail) -ForegroundColor $(if ($fail -eq 0) { 'Green' } else { 'Red' })
if ($fail -gt 0) { exit 1 }
