# test_v423.ps1 - v7.0 anti-forensics/impact hunt batch (research round):
#   R88 shadow copy deletion + recovery inhibition (T1490) - command lines from 4688 + Sysmon EID1 + PS 4104
#       high on delete/Remove-CimInstance/bcdedit recovery; medium on shadow-storage shrink
#   R89 Defender real-time kill switch or exclusions via command line (T1562.001)
#       high on DisableRealtimeMonitoring / sc stop / net stop / taskkill MsMpEng; medium on exclusion-only
#   R90 audit policy tamper (T1562.002) - auditpol /clear|/remove|/restore high; /set disable medium
#   R91 firewall rule or profile tamper (T1562.004) - delete rule / state off medium (bare add = silent, installer FPs)
#   R92 MFT attribute skew - SI/FN creation gap (T1070.006) - mft_recent Created vs CreatedFN > 2y, works without Sysmon
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$src = Get-Content -LiteralPath (Join-Path $repo 'Ophira.ps1') -Raw
. (Join-Path $PSScriptRoot '_casehelpers.ps1')

function Get-Fn([string]$name) {
    $m = [regex]::Match($script:src, "(?s)function $name \{.*?\r?\n\}")
    if (-not $m.Success) { throw "function $name not found" }
    return $m.Value
}

Invoke-Expression (Get-Fn 'Get-InvariantDate')
Invoke-Expression (Get-Fn 'New-HuntFindings')

$script:saved = @{}
$script:logs = New-Object System.Collections.Generic.List[string]
$script:Verbosity = 2
function Save-Rows { param([string]$Name, [object]$Rows) $script:saved[$Name] = @($Rows) }
function Write-CaseLog { param([string]$Message, [string]$Color = 'Gray') $null = $Color; $script:logs.Add($Message) }
function Get-KnownBadRegexes { @('(?i)mimikatz') }
function Test-IsUserWritablePath { param([string]$p) $null = $p; $true }
function Invoke-Hunt { New-HuntFindings | Out-Null; return @($script:saved['hunt_findings']) }
function Reset-Fixtures { $script:caseCsv = @{}; $script:saved = @{} }

# resolve Import-CaseCsv inside New-HuntFindings against the stub hashtable
$imports = [regex]::Matches((Get-Fn 'New-HuntFindings'), "Import-CaseCsv '([^']+)'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
$caseCsvTemplate = @{}
foreach ($n in $imports) { $caseCsvTemplate[$n] = @() }
$script:caseCsv = $caseCsvTemplate
function Import-CaseCsv { param([string]$Name) if ($script:caseCsv.ContainsKey($Name)) { return @($script:caseCsv[$Name]) }; return @() }

$T = '2026-11-15'
$bad = 0
function Check([string]$name, [bool]$ok) {
    if ($ok) { Write-Host "  PASS  $name" -ForegroundColor Green }
    else { Write-Host "  FAIL  $name" -ForegroundColor Red; $script:bad++ }
}

# ---------- R88: shadow copy deletion / recovery inhibition ----------
Reset-Fixtures
$script:caseCsv['security_proc_events'] = @(
    [pscustomobject]@{ Time = "$T 10:00:00"; NewProcess = 'vssadmin.exe'; ParentProcess = 'cmd.exe'; CommandLine = 'vssadmin.exe delete shadows /all /quiet' },
    [pscustomobject]@{ Time = "$T 10:05:00"; NewProcess = 'vssadmin.exe'; ParentProcess = 'cmd.exe'; CommandLine = 'vssadmin resize shadowstorage /for=C: /on=C: /maxsize=1GB' }
)
$script:caseCsv['sysmon_proc_create'] = @(
    [pscustomobject]@{ Time = "$T 10:01:00"; Image = 'C:\Windows\System32\wbem\WMIC.exe'; CommandLine = 'wmic shadowcopy delete' }
)
$script:caseCsv['powershell_events'] = @(
    [pscustomobject]@{ Time = "$T 10:02:00"; Id = '4104'; Message = 'Get-CimInstance Win32_ShadowCopy | Remove-CimInstance' }
)
$f = Invoke-Hunt
$r88 = @($f | Where-Object { "$($_.Rule)" -match 'Shadow copy' })
Check 'R88-1 delete shapes fire from all three command-line sources' ((@($r88 | Where-Object { "$($_.Severity)" -eq 'high' })).Count -eq 3)
Check 'R88-2 storage-shrink arm is medium' ((@($r88 | Where-Object { "$($_.Severity)" -eq 'medium' })).Count -eq 1)
Check 'R88-3 T1490 on every row' ((@($r88 | Where-Object { "$($_.Attck)" -match 'T1490' })).Count -eq $r88.Count)

# ---------- R88 negatives: benign vssadmin/bcdedit shapes stay silent ----------
Reset-Fixtures
$script:caseCsv['security_proc_events'] = @(
    [pscustomobject]@{ Time = "$T 10:00:00"; NewProcess = 'vssadmin.exe'; ParentProcess = 'cmd.exe'; CommandLine = 'vssadmin list shadows' },
    [pscustomobject]@{ Time = "$T 10:01:00"; NewProcess = 'bcdedit.exe'; ParentProcess = 'cmd.exe'; CommandLine = 'bcdedit /enum' }
)
$f = Invoke-Hunt
$r88n = @($f | Where-Object { "$($_.Rule)" -match 'Shadow copy' })
Check 'R88-4 benign vssadmin list / bcdedit enum stay silent' ($r88n.Count -eq 0)

# ---------- R89: Defender kill switch / exclusions ----------
Reset-Fixtures
$script:caseCsv['security_proc_events'] = @(
    [pscustomobject]@{ Time = "$T 10:00:00"; NewProcess = 'powershell.exe'; ParentProcess = 'cmd.exe'; CommandLine = 'Add-MpPreference -ExclusionPath C:\Users\Public\tool' },
    [pscustomobject]@{ Time = "$T 10:01:00"; NewProcess = 'powershell.exe'; ParentProcess = 'cmd.exe'; CommandLine = 'Set-MpPreference -DisableRealtimeMonitoring $true' },
    [pscustomobject]@{ Time = "$T 10:02:00"; NewProcess = 'sc.exe'; ParentProcess = 'cmd.exe'; CommandLine = 'sc stop windefend' }
)
$f = Invoke-Hunt
$r89 = @($f | Where-Object { "$($_.Rule)" -match 'Defender real-time kill|Defender exclusion added' })
Check 'R89-1 kill-switch shapes fire high (real-time off, sc stop), exclusion medium' ((@($r89 | Where-Object { "$($_.Severity)" -eq 'high' })).Count -eq 2 -and (@($r89 | Where-Object { "$($_.Severity)" -eq 'medium' })).Count -eq 1)
Check 'R89-2 T1562.001 on every row' ((@($r89 | Where-Object { "$($_.Attck)" -match 'T1562\.001' })).Count -eq $r89.Count)

# ---------- R90: audit policy tamper ----------
Reset-Fixtures
$script:caseCsv['security_proc_events'] = @(
    [pscustomobject]@{ Time = "$T 10:00:00"; NewProcess = 'auditpol.exe'; ParentProcess = 'cmd.exe'; CommandLine = 'auditpol /clear /y' },
    [pscustomobject]@{ Time = "$T 10:01:00"; NewProcess = 'auditpol.exe'; ParentProcess = 'cmd.exe'; CommandLine = 'auditpol /set /category:"Logon/Logoff" /success:disable' },
    [pscustomobject]@{ Time = "$T 10:02:00"; NewProcess = 'auditpol.exe'; ParentProcess = 'cmd.exe'; CommandLine = 'auditpol /get /category:*' }
)
$f = Invoke-Hunt
$r90 = @($f | Where-Object { "$($_.Rule)" -match 'Audit policy tamper|Audit category' })
Check 'R90-1 /clear high, /set medium, /get silent' ((@($r90 | Where-Object { "$($_.Severity)" -eq 'high' })).Count -eq 1 -and (@($r90 | Where-Object { "$($_.Severity)" -eq 'medium' })).Count -eq 1 -and "$($r90[0].Attck)" -match 'T1562\.002')

# ---------- R91: firewall rule/profile tamper ----------
Reset-Fixtures
$script:caseCsv['sysmon_proc_create'] = @(
    [pscustomobject]@{ Time = "$T 10:00:00"; Image = 'C:\Windows\System32\netsh.exe'; CommandLine = 'netsh advfirewall firewall delete rule name=all' },
    [pscustomobject]@{ Time = "$T 10:01:00"; Image = 'C:\Windows\System32\netsh.exe'; CommandLine = 'netsh advfirewall set allprofiles state off' },
    [pscustomobject]@{ Time = "$T 10:02:00"; Image = 'C:\Windows\System32\netsh.exe'; CommandLine = 'netsh advfirewall firewall add rule name=MyApp dir=in action=allow' },
    [pscustomobject]@{ Time = "$T 10:03:00"; Image = 'C:\Windows\System32\netsh.exe'; CommandLine = 'netsh advfirewall show allprofiles' }
)
$f = Invoke-Hunt
$r91 = @($f | Where-Object { "$($_.Rule)" -match 'Firewall' })
Check 'R91-1 delete rule + state off fire medium' ($r91.Count -eq 2 -and "$($r91[0].Severity)" -eq 'medium' -and "$($r91[0].Attck)" -match 'T1562\.004')
Check 'R91-2 add rule (installer FP) and show stay silent' (-not ($f | Where-Object { "$($_.Evidence)" -match 'add rule|show allprofiles' }))

# ---------- R92: MFT SI/FN creation skew (> 2y) ----------
Reset-Fixtures
$script:caseCsv['mft_recent'] = @(
    [pscustomobject]@{ Drive = 'C:'; Entry = '100001'; Created = "$T 10:00:00"; CreatedFN = '2020-01-01 10:00:00'; Name = 'backdated.exe'; Path = 'C:\Users\jsmith\Downloads\backdated.exe' },
    [pscustomobject]@{ Drive = 'C:'; Entry = '100002'; Created = '2020-01-01 10:00:00'; CreatedFN = "$T 10:30:00"; Name = 'forwarded.dll'; Path = 'C:\Users\jsmith\AppData\Local\Temp\forwarded.dll' },
    [pscustomobject]@{ Drive = 'C:'; Entry = '100003'; Created = "$T 10:00:00"; CreatedFN = "$T 10:00:05"; Name = 'normal.exe'; Path = 'C:\Users\jsmith\Downloads\normal.exe' },
    [pscustomobject]@{ Drive = 'C:'; Entry = '100004'; Created = '2024-04-01 10:00:00'; CreatedFN = "$T 10:00:00"; Name = 'Character Map.lnk'; Path = 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Administrative Tools\Character Map.lnk' }
)
$f = Invoke-Hunt
$r92 = @($f | Where-Object { "$($_.Rule)" -match 'SI/FN creation gap' })
Check 'R92-1 both skew directions fire, near-equal pair stays silent' ($r92.Count -eq 2 -and "$($r92[0].Severity)" -eq 'medium' -and "$($r92[0].Attck)" -match 'T1070\.006')
Check 'R92-2 evidence carries both timestamps' ("$($r92[0].Evidence)" -match '2020-01-01' -and "$($r92[0].Evidence)" -match "$T")
Check 'R92-3 OS-managed re-stamp shape stays silent (upgrade-copied Start Menu items)' ($r92.Count -eq 2 -and -not (@($r92 | Where-Object { "$($_.Entity)" -like '*.lnk' }).Count))

# ---------- wiring pins ----------
$iR87 = $src.IndexOf("trace 'R87'")
Check 'W1 R88 block sits after the R87 trace' ($src.IndexOf("'Shadow copy deletion or recovery inhibited'", $iR87) -gt $iR87)
Check 'W2 R92 block sits after the R91 trace' ($src.IndexOf("'MFT attribute skew - SI/FN creation gap'", $src.IndexOf("trace 'R91'")) -gt $src.IndexOf("trace 'R91'"))
Check 'W3 huntHi whitelist covers the three high families' ((($src -match 'Shadow copy deletion\|') -or ($src -match '\|Shadow copy deletion')) -and (($src -match 'Defender real-time kill switch\|') -or ($src -match '\|Defender real-time kill switch')) -and (($src -match 'Audit policy tamper\|') -or ($src -match '\|Audit policy tamper')))
Check 'W4 tactic map covers T1490' ($src -match "'T1490'\s*=")
Check 'W5 tactic map covers T1562.002 and T1562.004' (($src -match "'T1562\.002'\s*=") -and ($src -match "'T1562\.004'\s*="))
Check 'W6 Impact stage Pat covers shadow copy' ($src -match "Stage = 'Impact';\s+Pat = '[^']*shadow copy")

if ($bad -eq 0) { Write-Host 'test_v423: ALL PASS (17)' -ForegroundColor Green; exit 0 }
Write-Host "test_v423: $bad FAILED" -ForegroundColor Red; exit 1
