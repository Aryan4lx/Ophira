## v7.2 - reliability, safety, and report hardening

Headline: same single-file toolkit, hardened where real incidents and scale exposed sharp edges - offline-safe hashing, honest verdict inputs, injection-safe reports and deploy, and pinned test runs.

- Hashing no longer depends on Get-FileHash module autoload: a pure .NET SHA-256 helper is used across manifests, case packages, Verify and fixtures; startup normalizes PSModulePath for Windows PowerShell 5.1.
- CSV reads are memoized per case file with Save-Rows invalidation; hot Sysmon network/DNS/image and IOC-hit collectors use List[object] instead of array +=.
- Verdict integrity: Sigma filters fail loud instead of silently skipping; escalation counts distinct evidence families (derived attack chains stay report-visible but never add escalation weight); signature lookup failure returns Unknown, not unsigned; valid-but-untrusted publishers are labeled honestly; NO-COMPANY only penalizes signatures that are neither Valid nor Unknown.
- Coverage: percent_unweighted uses real collected/total math (distinct from weighted coverage); SMB shares/mounts and stored Credential Manager targets are reported on separate lines.
- Client safety: Deploy rejects unsafe CaseID/SharePath values; redaction matches whole tokens and uses collision-free placeholders; case-session and fleet temp dirs are unique and cleaned in finally; embedded RULES JSON escapes U+2028/U+2029.
- Report hardening: user/rule-derived text is escaped at Sigma/SRUM/fleet sinks; per-rule and lookup links moved out of summary elements; JSON/NDJSON/HTML outputs are written without BOM, including fleet/focus reports and vol3 quick-pass JSON.
- Supply chain: optional Setup tool hash pins via tools\tool_pins.txt (copy tools\tool_pins.txt.sample); mismatches refuse install and every download is recorded to tools\tool_receipts.txt.
- Tests: new suites cover SHA-256, client safety, CSV cache, verdict families, worker drift, signature/scoring honesty, supply-chain pins, report escaping/no-BOM and behavioral hostile-payload report escaping; report-region extraction is structural and the suite pins Windows PowerShell 5.1 module paths.

## v7.1 - hygiene release: version bump, gitignore

Headline: the toolkit stays the same; the working tree gets clean and the release line advances.

- Version bump 7.0 -> 7.1 across `Ophira.ps1` header and `$ScriptVersion`.
- Gitignore: `_ui_mockups/` working tree (mockups, PNGs) excluded from git so the tree stays clean.
- USB first-seen device -> execution already ships as R63 (medium, T1091); the Tier-1 hunting backlog (R63-R67) is fully shipped, so no new rule was needed here.
- No behavior change: syntax gate and fixture suites stay green.

## v7.0 - attack chains, hunt rules R77-R99, fleet drift tracking, payload story, verdict honesty

Headline: the report now answers "how did they get in, what did they touch, which hosts are one intrusion" - and says noticeably less nonsense while doing it.

- Structured finding joins (S1): hunt_findings gains EvidenceTime + JAccount/JLogonId/JProcess/JIp join keys, emitted by R62/R67/R68/R70/R75 (backward compatible - all optional)
- Attack-chain engine (S2): New-AttackChains stitches flagged findings (hunt, Sigma crit/high/medium, t-corr candidates) into per-entity timelines - credential -> logon -> execution -> network -> lateral -> persistence; alias keys cover accounts (incl. session-story SessionKeys and profile SIDs), logon IDs, source IPs and hosts; csv\derived\attack_chains.csv + report chain cards (nav 'chains', cap 12); honesty gates: score-3 chains need 3+ evidence sources AND 2+ rules, and the weight-2 verdict signal needs 3+ distinct score-2 chains
- Attack-chain posture matrix: Get-AttackStageMap maps every hunt rule to 12 kill-chain stages (Initial access through Command and control, plus Collection and Exfiltration); the report shows which stages fired vs checked-but-empty ("an empty stage is no findings, not verified clean"), and the case draft gets the same one-liner
- ATT&CK technique chip strip (S6): Get-AttackTacticMap (now 60 technique->tactic entries) groups hunt + chain techniques into tactic-grouped chips in the report tactics section; zero-hit hides the strip
- Hunt rules R77-R99 (three research batches): R77 ADIDNS wildcard/WPAD audit (T1584.002), R78 internet-origin shortcuts via MOTW (T1566.001, Startup copies T1547.009), R79 per-account Kerberos SPN sweep (T1550.002), R80 packed-unsigned binaries from PE inspection (T1027.002), R81 decoded PowerShell download-and-execute (T1059.001), R82 DGA/NXDomain storm per process (T1568.002), R83 non-browser DoH endpoint resolution (T1071.004), R84 remote-service install joined to the network logon that preceded it, R85 code-integrity policy disable + autoruns breadth (Active Setup StubPath, Policies Explorer Run, RunOnce Setup; T1553.002), R86 hosts-file tamper (block-vendors high, non-loopback redirect medium; T1562.001/T1565.001), R87 bulk egress coincident with USB device activity (SRUM x USBSTOR, T1052 - new Exfiltration stage), R88 shadow-copy/recovery inhibit (T1490, high) + storage-shrink arm, R89 Defender kill-switch/exclusions via command line (T1562.001, high/medium ladder), R90 audit policy tamper (T1562.002), R91 firewall disarm (T1562.004), R92 MFT SI/FN creation skew (T1070.006), R93 unsigned startup-folder executables (T1547.001), R94 ransom-note mass-drop (T1486, high), R95 double-extension droppers (T1036.007), R96 archive-staging bursts by one non-browser process (T1560.001 - new Collection stage), R97 Sysmon stop->restart within 15 minutes (T1562.001; Sysmon EID 4 now collected), R98 event-log clear via command line (T1070.001), R99 msbuild proxy-execution of user-writable projects (T1127)
- FP calibration (from a real-case noise review): the report opens with a "Work these first" triage strip - the top 5 ranked leads right under the verdict banner; typed-execution high now requires an actual executable path in the typed string (folder navigation was firing HIGH); MFT timestamp-skew skips system locations and non-executables (OS upgrade re-stamps produced 16 false highs); .lnk dropped from the unsigned-startup rule (shortcuts are never signed); ShimCache scrub survivors demoted to info with an explanatory note
- 4104 self-noise gate (data honesty): script-block logging captures Ophira's own compile blocks during collection, and rule regexes matched their own source text; Test-PsEventSelfNoise excludes them at the collector and at all eight 4104 consumers - the report can no longer cite the tool's own source as attacker evidence; excluded rows stay in powershell_events.csv
- Payload arrival & execution evidence: new always-rendered report section (own nav entry, no dead links) combining browser IOC hits, the entry-point story, PE inspection and decoded PowerShell; entry-point story correlates browser downloads -> URL/host -> preceding visits/searches -> MOTW origin -> execution across amcache/prefetch/processes
- Binary forensics: module 5.7 PE header inspection (compile timestamp, section table, exec-section entropy, certificate dir, signature status -> pe_inspect.csv, packed-unsigned flag -> R80); New-PsDecode decodes -enc/base64 (incl. gzip) 4104 payloads -> ps_decoded.csv (-> R81)
- Analyst annotations (read-only tool honored): annotations.json in the case root suppresses false-positive findings ('false-positive' by 'rule|entity' key) or overrides the verdict level (rank 0-4); FP rows leave the verdict input but stay visible in the report; overrides add a caveat, an AnalystOverride field and a narrative line; an annotations table renders in the report
- Fleet-over-time: New-FleetTrend diffs each Analyze sweep against the previous fleet outputs (roster changes, verdict escalations/de-escalations, new shared indicators, campaign grown/changed/new/ended) -> fleet_trend.csv + console block + HTML section; fleet_history.csv accumulates per-host verdicts -> drift table (last 8 sweeps, V-rank badges) + per-host verdict-rank SVG chart in fleet_report.html; campaign ties v2 made locale-proof (earliest-stamp picks compare real time, not strings)
- -Mode Verify: chain-of-custody check - re-hashes every manifest.txt row, verifies the PACKAGE SHA256 against the zip, reports changed/missing/extra files (VERIFY OK/FAILED with per-file detail)
- Delta extensions: account+source-IP sign-in pairs (NewAccountSourceIp), USB serials (NewUsbDevice), Defender weakening (DefenderWeakened)
- Analyst export pack (S5): l2t_timeline.csv (log2timeline format for Timeline Explorer/plaso) + ioc_package.csv (hunt findings high+, IoC hits, driver blocklist matches) to the case root
- Chronological attack-window chart: adaptive 1h/6h/1d/7d SVG buckets in the Activity picture, finding-bearing buckets highlighted, locale-invariant labels
- Markdown case summary: case_summary.md - ticket-paste digest of verdict, signals, top findings, entry points and IOC hits
- Report UI: full-value modal on both reports (click opens a dialog instead of inline expand; ESC/backdrop/X close; print keeps inline expansion), focus-page nested-clip-cell table break fixed (a real case had 29 misaligned rows), squeezed table columns fixed, lead cards clip long evidence to a pointer into the section
- FP notes appendix: benign-shape context per fired rule (backup tools drop readmes, vendor updaters are unsigned...) so mediums can be dismissed with evidence, not vibes
- Collector polish: MOTW covers AzureAD (S-1-12) profiles; R79 pre-checks distinct services before the window walk; banner replaced with a clean letter-spaced header (the figlet logo was unreadable in Windows Terminal)

## v6.9 - hunt rules R74-R76 (run-key breadth + Kerberos join + boot-config tamper)
- R74 run-key breadth (T1547.001): registry writes on Run/RunOnce/Policies-Explorer-Run paths during the log window flag medium; a valuename ending in a backslash (null-terminated, invisible in regedit) flags high via the 'Hidden run-key valuename write' huntHi term
- R75 Kerberos ticket-request join (T1558): non-lsass/svchost process opening port 88 joined to a 4768/4769 ticket request from the same IP within 5 minutes flags medium
- R76 bcdedit tamper surface (T1553.002): testsigning yes/on/1 flags high ('Test-signing enabled (bcdedit)'), nointegritychecks yes/on/1 flags high ('Integrity checks disabled (bcdedit)'); /enum and off stay silent; scanned across 4688 + Sysmon EID 1 + 4104
- lint: test_v279 stub params annotated (PSReviewUnusedParameter suppressed)

## v6.8 - hunt rules R71-R73 + CI checkout@v5
- R71 DNS cache C2 sweep (medium, T1071.004): scores dns_cache rows - non-browser process, tunneling length ratios (>0.75), rare TLDs, known-bad domains; dedicated medium verdict door
- R72 driver blocklist tamper scan (high, T1554 + T1112): Sysmon EID 13 on SiPolicy / CODE INTEGRITY POLICY OPTIONS registry paths + command surface on bcdedit testsigning / dconfig CI checks
- R73 7045+4624-Type-3 lateral join: system new-service installs joined to network logons sharing the account within the log window
- CI: actions/checkout v4 -> v5 (Node 20 deprecation)

## v6.7 - fleet campaign ties v2 (accounts, source IPs, USB, spans)

Campaign stitching (which hosts are ONE intrusion?) now uses every identity surface the toolkit collects, not just lateral/hash/indicator/wave edges.

- **Three new tie types** in New-FleetCampaigns: same-account sign-ins across hosts (from session stories - machine/SYSTEM/DWM/UMFD/Window Manager accounts excluded), shared source IPs (session sign-in source + lateral SourceIp -> target host; LOCAL/'-'/empty/127.*/::1/169.254.* never tie), and the same USB storage serial on multiple hosts (serial-less/'0' rows skipped).
- **Campaigns gain a Span** (activity window = min to max of every tie-evidence time in the cluster; time-less ties leave it empty) and a **Flagged count** (n of m host(s) at SUSPICIOUS or above).
- **Fleet report**: campaigns table renders the span and the flagged count next to the worst verdict; the meta line and the campaign story card document all 7 tie types and the activity window.
- Host/user matching stays case/whitespace-normalized (JSmith = jsmith, WS-01 = ws-02); the MSSP cross-client guard holds for every new edge type (cross-client ties recorded, never merged).
- Fleet harvest reads csv\context\usb_devices.csv per case (cap 5000 rows).
- No verdict weight change - campaigns remain aggregation of existing per-host verdicts.
- tests: test_v68.ps1 (27 checks: 3 new edge types + exclusions, span min-max/empty, flagged roll-up, client guard, case-normalization, evidence dedupe, harvest + report wiring pins).

## v6.6 - session stories (per-session investigation narrative)

The report now reconstructs what each interactive account DID between logon and logoff, as a card per session: logon (type/source), lock/unlock and fast-user-switch bookends, in-session activity, and how the session ended.

- **Collector widened**: Security lifecycle events 4634/4647/4800/4801/4778/4779 + LSM EID 23 are now collected (were report-only or missing); 4624 parse gains the Target SID so UserAssist rows can be attributed by account even without profile_list.
- **New-SessionStories** -> csv\derived\session_stories.csv: sessions from 4624 types 2/7/10 (DWM/UMFD excluded) plus LSM console sessions when Security auditing is partial (deduped within 60s); bookends by LogonId (latest session wins - IDs recycle) and LSM by user+time (Security wins); activity joins = 4688 + 5145 by LogonId (session-joined) and UserAssist by SID/account inside the covering span (account history); end reason = explicit logoff/switch-away > LSM disconnect > system shutdown/reboot within 5 min of last activity > open at window end > end not captured; chips = first-session-for-account, off-hours/weekend start, ended-by-reboot, fast-user-switch handoff pairs (within 15 min).
- **Report**: new 'Session stories' section (per-session cards, newest first, 12 shown, 40 rows per card + pointer, chips + duration + end reason on the header) between Logons and User activity; fleet report gains a per-host session-stories table; coverage gains the session_stories row (35 sources).
- No verdict weight - attribution narrative only. No new signal floors.
- tests: test_v67.ps1 (36 checks: session assembly, bookend kinds, LSM dedup/fallback sessions, 4688/5145/UserAssist joins, end reasons incl. shutdown-after-activity, chips, wiring pins); test_v264 coverage 34->35 sources (A7 21/35 = 75%); test_v266 nav pin +sessions; test_v267 safe-int cast; test_v279 regen steps 26->27; test_v221 PS-compat catch (-in -> -contains).

## v6.5 - service / run-key / DCOM hunt rules (Tier 2)

Three hunt rules covering persistence and lateral-movement surfaces that were report-only until now.

- **R68 7045 service-binary triage** (high/medium, T1543.003): new-service installs whose binary's first token is a LOLBin (powershell/cmd/rundll32/mshta/regsvr32/wscript/cscript/msbuild/installutil/certutil) flag HIGH; binaries under user-writable paths flag MEDIUM; legit System32 and quoted-vendor paths stay silent. Dedup per service name; 'LOLBin service binary' joined the floor-3 credential-dump regex.
- **R69 Run-key autostart LOLBin+tell** (medium, T1547.001): Run/RunOnce values whose command starts with a LOLBin AND carries a tell (encoded/hidden/nop flags, http(s), UNC payload, appdata/temp/programdata path). Bare LOLBin without a tell stays silent - the OneDrive-shaped vendor entries this box ships never flag.
- **R70 DCOM lateral command surface** (medium, T1021.003): MMC20.Application / RunHTA / ExecuteShellCommand strings across 4688 command lines, Sysmon EID 1, and PowerShell 4104 scriptblocks; dedup per pattern+source.
- tests: test_v66.ps1 (26 checks: per-rule severity/entity/evidence, dedup + filter negatives, kind mapping, wiring pins); test_v279 trace blocks 58->61; test_v280a literal-highs 30->31; test_v220 huntHi regex pin extended; version sweep covered the 4 escaped-regex test files (v46/v47/v48/v49).
- **Release kits + headless cookbook** (README + release workflow, no script change): releases now ship three zips - script-only (<1 MB), **lite** (~34 MB: hayabusa + Sigma rules, EZ parsers, LOLDrivers, winpmem) and **bundle** (~113 MB: every tracked tool incl. chainsaw/YARA/vol3/SQLECmd) - all hashed in SHA256SUMS; README gains the kit table (what runs with no tools\ and the Setup fallback) and a headless one-liner cookbook (what/why/when per `-Mode`, `-ExitVerdict` for schedulers, the two marked prompts).

## v6.4 - credential-dump + lateral-intro hunt rules (Tier 1)

Five hunt rules from the R&D backlog, all running on data Ophira already collects.

- **R63 USB first-seen then execution trail** (medium, T1091): a USB device's install-key LastWrite followed by binary executions (prefetch LastRun/PreviousRun0-6, userassist executables) within -2/+30 min; one finding per device, evidence lists the nearest binaries. Rides the hunt catch-all (no door).
- **R64 LSASS dump artifacts** (high, T1003.001): Sysmon EID 11 TargetFilename `lsass*.dmp`, plus the command-line surface `comsvcs.dll ... MiniDump` across 4688 / Sysmon EID 1 / PowerShell 4104. Powers the floor-3 credential-dump regex term 'LSASS dump'.
- **R65 hive dump + dump-tool command surface** (medium/high, T1003.002/T1003/T1003.003): `reg save` of SAM/SYSTEM/SECURITY/SOFTWARE hives (medium), secretsdump (high), ntdsutil (high) in command lines / 4104 scriptblocks - command-surface coverage the leaf-name R50 pack never had.
- **R66 Defender / LSA protection disabled via registry** (high, T1562.001): Sysmon EID 13 - DisableAntiSpyware / DisableRealtimeMonitoring / DisableAntiVirus set nonzero, or RunAsPPL (Control\Lsa[\OSConfig]) set 0. Value-aware (trailing-hex parse of `DWORD (0x00000001)` shapes); GPO re-enable writes (0 on Defender keys, nonzero on RunAsPPL) never flag; unparseable values skipped, never guessed.
- **R67 suspicious scheduled task action** (medium, T1053.005): 4698 task Command whose first token is a LOLBin (powershell/cmd/rundll32/regsvr32/mshta/...) or lives in a user-writable path; dedup per TaskName.
- tests: test_v65.ps1 (24 checks: per-rule windows/dedup/filters/kind-mapping, value-parse shapes, wiring pins); test_v279 trace blocks 53->58; test_v280a literal-highs 28->30; test_v220 huntHi regex coverage pin extended.

## v6.3 - Audit-CVE + process genealogy hunt rules

Two new hunt rules ported from the shipped Sigma set (both credit 13Cubed), plus t-corr depth-2 chains.

- **t-corr depth-2 chains**: pivots = each seed's rank-1 neighbour plus any candidate-flagged neighbour; from each pivot the top-2 neighbours within +/-30 min of the PIVOT's run time (Seed - Via - Name reads as one execution path, `Via` column, Bond 'chain hop', cap 100 chain rows). Fleet spread collector skips Via rows (they are not seed<->neighbour pairs); report table gains the Via column + honest path meta. Analytics-only - no verdict impact.
- **R61 Audit-CVE exploitation events** (high, T1203, floor-3 verdict door): module 4.10 now pulls Application log events from the `Microsoft-Windows-Audit-CVE` provider (`Get-FilteredEvents -Provider`) into `csv\logs\audit_cve.csv` - CveEventWrite is the OS itself reporting a known-vulnerability exploitation attempt (Sigma f1c99d55 critical; in practice CVE-2020-0601-class). One high finding per row; report desc/emptyWhy rows + supertimeline weave + coverage row added.
- **R62 System process wrong parent** (medium, T1036.005): process genealogy over `security_proc_events` (4688 ParentProcessName) + `sysmon_proc_create` (EID 1 ParentImage) - a core system binary (svchost/taskhost/lsm/lsass/services/lsaiso/csrss/wininit/winlogon) whose parent sits outside System32/SysWOW64 and is not a known product filter (SavService/ngen/MsMpEng leaves, null/empty parents skipped) is a masquerade or injection-spawn shape; deduped per child|parent pair across both sources (Sigma cf1c2cd4, 13Cubed Process Genealogy v2).
- **Research backlog**: docs\research\2026-11-26-hunting-backlog.md - prioritized next candidates (USB-then-exec windows, LSASS dump file names, reg-save/hive-SMB command scans, Defender/PPL registry disables, DNS C2 scoring) with source rule IDs.
- tests: test_v64.ps1 (23 checks: R61 finding shape, R62 violations/filters/dedup, trace lines, wiring pins); version-pin sweep 14 suites; test_v264 coverage 33->34 sources, test_v279 trace blocks 51->53, test_v280a literal-high 27->28.

## v6.2 - t-corr upgrades + fleet t-corr spread
- New-TCorr (per-host temporal execution correlation) now keeps the **top 3 candidates per seed** (was best-only) with a Rank column, so the analyst sees the neighbourhood of a flagged binary, not just its loudest neighbour.
- Seeds broadened: medium/high hunt findings plus **IOC-hit** and **YARA-hit** binary names (same .exe-leaf rule). A candidate that is itself flagged gets a 'candidate flagged' bond marker; 'bidirectional' bonds unchanged.
- Report t-corr table: Rank column + updated honesty meta (seed sources, both bond meanings).
- Fleet (-Mode Analyze): each host's derived exec_tcorr.csv is collected; correlation pairs recurring on **2+ hosts** are surfaced as FLEET T-CORR SPREAD (console + fleet_tcorr.csv + fleet report h2) - shared toolkit behaviour across hosts, campaign-grade evidence.
- tests: test_v61.ps1 (16 checks: top-3 ranking, IOC/YARA seeding, flagged-candidate bond, fleet wiring); version-pin sweep across 20 suites; region window re-pinned.

## v6.1 - sigma baseline-diff + fleet campaign narrative

Tuning becomes systematic: each host's own history decides what is background, and fleet clusters read as one story.

- **Sigma baseline-diff (analyst-side)**: the first `-Mode Parse` of a host writes `baselines\sigma_<host>.csv` next to Ophira.ps1 (per-rule SeenCount/HitsSum/MaxLevel). Every later Parse classifies each rule **new / spike / chronic** against that history (spike = >= 2x this host's own average + 5 headroom, so a single-hit flake never spikes) into `csv\derived\sigma_baseline_diff.csv` (regen step 26). The sigma section then states the comparison honestly - "compared against N prior collection(s) of this host" - and annotates chronic low/medium rules as host-normal background. Verdict levels are untouched and critical/high rules NEVER fold, no matter how chronic.
- **Fleet campaign narrative**: the largest union-find cluster now renders as a story card in fleet_report.html - hosts, shared evidence, worst verdict, and a suggested first pivot - instead of a bare table row.

Test suite: `test_v61.ps1` (18 checks) - classification math (new/chronic/spike), baseline merge accumulation, unsafe-host-name sanitization, log line, report/fleet wiring pins.

## v6.0 - user MRU artifacts (hands-on-keyboard execution evidence)

What the interactive human typed and launched - RunMRU, TypedPaths and MUICache, three cheap registry artifacts that survive even when amcache/prefetch do not.

- **New collector (module 5.2)**: `csv\artifacts\user_mru.csv` - per-profile MUICache friendly-name entries (suffix stripped), Win+R RunMRU commands (sentinel byte trimmed, MRUList dropped) and Explorer TypedPaths values.
- **R60 hunt rule**: a typed (`RunMRU`/`TypedPaths`) path resolving to an executable inside a user-writable directory is HIGH `T1204` - direct hands-on-keyboard staging - with a dedicated floor-2 verdict door. Non-path typed entries render as info context; MUICache user-writable binaries are LOW (installer churn is common there - no verdict weight).
- **Report**: new "User MRU artifacts" block in the Host state section (kind-classed, SID-resolved users, cap note) + evidence-index description.
- Coverage: collector joins the worker-shared function set; live-tested on a fresh case (RunMRU/TypedPaths/MUICache all captured).

Test suite: `test_v60.ps1` (15 checks) - registry-stub parsing for all three kinds (suffix strip, sentinel trim, MRUList/url-noise drops), R60 severity gates (writable-exe high / non-path info / MUICache low with system-dir skip), verdict-door wiring and full plumbing pins.

## v5.9 - cross-artifact consistency engine

One artifact's execution claim vs another source's silence - the tamper-hunting view between prefetch, shimcache, amcache and process auditing.

- **PREFETCH-GAP (analyst pivot view, no verdict weight)** - shimcache executed-flag=1 on a non-Windows path, prefetch demonstrably populated (>=50 entries) yet silent on the name. E2E truth: a healthy box shows dozens of benign gaps (installer payloads, AV self-scans, prefetch rotation), so this deliberately carries no signal - it earns attention only when the binary is suspicious elsewhere. Emitted at low severity with a churn-honest detail line.
- **AMCACHE-GAP (floor-2 signal)** - process-creation auditing (4688/Sysmon EID 1) recorded a run from a user-writable path, amcache has no record: the rare, real tamper shape (hive wiped/disabled, or a system binary relaunched from a copy).
- **STAGED-NORUN (context only)** - amcache lists a user-writable .exe that prefetch, process events and shimcache all say never ran (capped at 15 rows; exe-only to avoid never-loaded-library noise).
- Report: new "Cross-artifact consistency" block in the Hunt section with per-kind severity classing and an honesty meta explaining which shapes matter and why. New derived artifact `csv\consistency_flags.csv` (25 regen steps now).

Test suite: `test_v59.ps1` (22 checks) - all three checks' FP gates (populated-source floors, Windows-path exemption, exe-only staging cap), the amcache-gap door, the deliberate ABSENCE of a prefetch-gap door, and full wiring pins.

## v5.8 - lateral-movement pack (R57-R59)

New hunt rules close the biggest detection gap: remote execution landing on the triaged host.

- **R57 PsExec-family service install (high)** - EID 7045 rows in `system_new_services` whose service or binary matches the remote-exec family (`psexesvc`, `psexec`, `paexec`, `remcom`, `winexesvc`, `csrss_svc`). Classic admin-tool noise stays out: benign installs never match.
- **R58 Impacket/wmiexec signatures (high/medium)** - 4688 command lines: `cmd.exe /Q /c` (wmiexec-style remote shell), `C:\Windows\Temp\<8-hex>.bat` spawned by `schtasks.exe`/`services.exe` (atexec-style), plus WMI-spawned shells (`wmiprvse.exe` parenting cmd/powershell, medium - also fires for legit admin tooling, kept out of the high floor).
- **R59 remote privileged logon (medium)** - 4624 type-3 network logons whose LogonId also has a 4672 special-privileges event: lateral movement with elevation, not just any SMB traffic.

Verdict doors: PsExec-family service install and Impacket signatures enter at floor 3 (dedicated `Add-Signal` lines, no catch-all double-counting); WMI-spawned shell and remote privileged logon at floor 2.

Test suite: `test_v58.ps1` (16 checks) - behavioral fixtures for all three rules + verdict-door wiring; rule count pins updated (47 -> 50 trace blocks).

## v5.7 - Sigma FP tuning: shape-based routine-noise classifier

- **Test-SigmaRoutineNoise** (new): classifies two workstation-noise SHAPES regardless of which hayabusa rule names them - (1) EID 5379 credential-manager reads by an interactive local user (browsers/OS vault polling; 700-1500/case on real boxes), (2) EID 4104 scriptblocks that are module/class code replayed into the log by auto-loading (Posh-SSH-style .psm1 bodies - the 'Malicious PowerShell Commandlets high' storm). An attacker-marker guard (IEX/DownloadString/-enc/Start-Process/Win32_Process.Create/...) keeps hostile blocks OUT of the fold even when they carry module-ish text; SYSTEM-context 5379 stays visible.
- Wired at all three consumers: verdict signal pipeline (module-code high storms no longer count toward 'Sigma detection - high'), glance clean-check counts, and the report's `$hayRows` (ATT&CK + sigma + leads inherit the cleaned set). Rule-level static tuning stays in tools\sigma\suppress.txt; the report renders a counted 'folded as routine shapes' line (same honesty contract as the suppress line).
- Burst context tagging in the sigma drill-down: a rule with >=20 hits sharing <=2 distinct contexts (the 125x identical explicit-logon tuple) is tagged 'single context xN - repeated pattern' and embeds only the distinct contexts instead of N timestamp-sorted copies.
- Observed verdict impact on the real case corpus: OPHIRA_..._20261120_105439 flips LIKELY COMPROMISED -> SUSPICIOUS - its sigma-high floor leaned entirely on the 34x Posh-SSH module-code storm (33/34 fold; the 1 survivor is an update-checker body carrying no verdict weight). The 20261121 case is unchanged (SUSPICIOUS, no sigma-fed signals before or after).
- New tests: tests\test_v57.ps1 (21 checks - classifier shapes incl. attacker-guard negatives, all three pipeline wiring pins, fold-after-suppress ordering, burst tag); test_v218's MAX_PATH guard now checks git-tracked files (the ZIP ships the repo tree, not derived local dirs like share\ whose evidence copies carry arbitrary long names).

## v5.6 - client-safe share bundles (-Mode Share)

- **-Mode Share** (new): builds a client-safe share bundle from a case - copies the whole case EXCEPT analyst-side files (redact_map.csv and any script/binary artifacts), swaps in the redacted report when `-Redact` ran (falls back to the original with an explicit WARNING in the README), and writes a `SHARE-README.txt` (client label, verdict + coverage line, what was stripped, redaction state, generated-by stamp). `-SharePath` overrides the destination (default `<kit>\share\<case>`), `-ShareZip` also produces `<case>.zip` for one-attachment email handoff.
- Safety rails: destination inside the case itself is refused (no recursive self-copy); auto-detect picks the newest OPHIRA_* case with a "pin one with -ParsePath" note when several exist; copy failures per-file are reported, never fatal.
- Wired into the Advanced menu ([S] Share case) and the mode dispatch/ValidateSet; the Advanced wizard help text mentions the bundle.
- New tests: tests\test_v56.ps1 (28 checks - redacted swap, stripping, README contents, zip, newest-case auto-detect, -ParsePath pin, dest-inside-case guard, no-verdict honesty, wiring pins).

## v5.5 - client boundaries, findings JSON, redacted copy (ADR-0005 / ADR-0006)

- **-ClientName** (new param, all modes): optional MSSP client label stamped into case.json, the report provenance line, the findings JSON and the fleet view. Adopted automatically on -Mode Parse from the case metadata.
- **Fleet campaigns never merge across clients** (ADR-0006): New-FleetCampaigns takes a host->client map; a tie chain spanning two clients yields one campaign per client plus a `fleet_cross_client_ties.csv` row (ClientA/HostA/ClientB/HostB/tie evidence) - never one merged campaign. fleet_hosts.csv + fleet report gain a Client column; console banners label campaigns with their client.
- **ophira_findings.json** (ADR-0005): one normalized machine-readable findings file per case - verdict (level/signals/caveats), coverage (collected/total/percent/missing), top 50 leads and identity (host/client/case/analyst/preset/role) in a stable ADDITIVE-ONLY schema (`ophira-findings/1`). Written by a new regen step (24 total) so both New-Package and -Mode Parse produce it; SIEM/automation ingest no longer needs the HTML.
- **-Redact** (with -Mode Parse): writes `report_redacted.html` next to the untouched original - hostnames (case Computer + *.local/.lan/.internal/.corp/.localdomain), usernames (case Analyst + entities_accounts, well-known SID names excluded), internal (RFC1918) IPs and MACs tokenized as HOST-N/USER-N/IP-INT-N/MAC-N, case-insensitively (evidence stores 'jsmith', 'jsmith' for one identity). Public/attacker indicators are untouched; the token map stays analyst-side in `redact_map.csv`.
- New tests: tests\test_v55.ps1 (54 checks - findings schema + caps + null-verdict shape, cross-client guard incl partial chains + legacy no-map merge, redaction tokens/leaks/map). Suite re-pinned (regen 23->24 steps, version pins incl the escaped-regex '5\.4' form).

## v5.4 - fleet campaign clustering (cross-host intrusion grouping)

- **-Mode Analyze now groups hosts into campaigns** before the per-host rollup: hosts are unioned into the same campaign when tied by ANY cross-host evidence - lateral-movement chains (RDT parent executed on host A connects to host B which then shows the same child binary), multi-host binary hashes, shared high/med indicators (hunt findings + IOCs + beacon entities), shared public endpoints, or deployment waves (-DeployCaseID). Union-find over the tie list, singletons stay singleton.
- Each campaign emits a `fleet_campaigns.csv` row: CampaignID, HostCount, host list, worst verdict (rank order: LIKELY COMPROMISED > SUSPICIOUS > NO EVIDENCE > UNKNOWN), tie types, and first-seen/last-seen across the member cases. The fleet report gains a 'Campaigns' section (multi-host first, singleton count in the meta line).
- Fleet console banner now opens with the campaign count ('CAMPAIGNS: 1 campaign(s) covering N of M host(s)') - the analyst-facing question "which of these hosts are ONE intrusion" is answered up front.
- Evidence coverage in campaign ties is honest: hash ties only fire when both hosts actually produced binary hashes; chain ties note which direction (A ran parent -> B got child); single-host fleets (like this dev box) correctly produce zero campaigns.
- New tests: tests\test_v54.ps1 (19 checks - union-find, chain/hash/indicator/wave ties, worst-verdict ranking, single-node early-out, tie-label honesty) + wiring pins in test_v279/test_v3/test_v400; suite re-pinned (test_v267 B5 region4 window 8100 -> 8300).

## v5.3 - hunt-FP fix: signed near-name binaries + Hyper-V account fold

- **R36 no longer escalates validly-signed vendor binaries** (the verdict-drift bug found on the 20261121 case): a near-name hit whose on-disk signature is Valid stays LOW report-only even in a user-writable path - the vendor really ships that name (nvm.exe vs dwm.exe is a name coincidence, not masquerade). HIGH is now reserved for missing/uncheckable files (v2.81 semantics) and user-writable paths whose signature is NotSigned/HashMismatch/None. New test_v282 run-D pins it (45 checks).
- **Hyper-V VM session accounts fold into one card**: 4624 logons whose account is a bare per-session GUID ('NT VIRTUAL MACHINE' domain) previously spawned one raw-GUID account card each (28 on the ref case); they now aggregate under 'NT VIRTUAL MACHINE (Hyper-V VM sessions)'. Public-connections table got the missing 'VT' column header.
- Verdict regression: ref case parse goes LIKELY COMPROMISED 6 signals -> SUSPICIOUS 5 signals (hunt high 1 -> 0), matching its collection-time verdict. Full suite green.

## v5.2 - lint hardening + fleet-wave time parsing

- **Fleet deployment-wave timestamps** now parse through Get-InvariantDate (culture-safe) instead of a bare [datetime]::TryParse - wave detection is stable on non-en-US analyst machines.
- **Analyzer-clean**: netstat collector no longer assigns the automatic $PID variable (renamed to $ownerPid); canary-mode credential build uses the SecureString char-loop (same behavior, no plaintext-conversion call); explicit SuppressMessage attributes document the six PSReviewUnusedParameter false positives (params are used in nested scriptblocks the analyzer's body slice misses - each verified by source scan).
- Version pins updated in 10 suites; full suite green; verdict regression clean (3 real cases unchanged).

## v5.1 - locale-invariant evidence-time parsing

- **Get-InvariantDate culture-safe**: the shared evidence-time parser now falls back through InvariantCulture, NumberStyles/DateTimeStyles with AdjustToUniversal|AllowWhiteSpaces, raw ISO substring parse and epoch-millis before giving up - evidence stamps from non-en-US analyst machines (or mixed-dialect CSVs) can no longer mis-sort or degrade to 'unknown'. All five consumer sites routed through it: user-activity last-seen ticks, report evidence-time formatting, entity-card First/Last-seen sort, Defender-detected detail line, focus-engine group First/Last-seen sort.
- **Suite**: new tests\test_v51.ps1 (17 checks: the helper itself, the five consumer sites wired, version pin); test_v260/test_v264 gained real Get-InvariantDate extraction (their IEX'd verdict/parser blocks now call it); version pins bumped in 6 suites.
- Full suite green; E2E on the newest real case reproduces its pre-existing verdict exactly (the LIKELY COMPROMISED escalation there came from the legitimate v4.x SRUM egress signal at a pre-v5.1 regen, not from this change).

## v5.0 - QA/tooling hardening (Track 5 complete)

- **Setup supply-chain guard**: tools\tool_pins.txt (lines name=sha256) - a pinned tool whose downloaded hash mismatches is refused, never installed. Every successful download appends name|asset|sha256|date to tools\tool_receipts.txt, so a case can later prove which binary version produced its evidence.
- **Verdict regression harness**: tests\run-verdict-regression.ps1 replays every OPHIRA_* case through -Mode Parse on a throwaway copy and diffs verdict level/confidence/signal-count against tests\verdict_baseline.txt (-WriteBaseline to refresh consciously). Baseline recorded for 3 real cases; gate exits 1 on drift.
- **CI-runnable E2E gate**: tests\make_fixture_case.ps1 builds a deterministic synthetic case (xray.exe story - Defender detection, encoded PowerShell, public connection + DNS cache, brute-force cluster, evil scheduled task) and tests\test_v50.ps1 drives the real script over it end-to-end: 21 checks covering verdict, hunt findings (encoded command / near-name lookalike / known-bad pattern - and NO explorer false-high), DNS-attributed connections, t-corr pair, supertimeline, entity cards, leads, report + dossier + SIEM export. Fixture amcache paths use real \Device\HarddiskVolume dialect.

## v4.9 - Fleet deployment waves (Track 4)

-Mode Analyze now reads each host's amcache and detects binaries whose first-seen lands within the same window across multiple hosts: a 30-minute spread is flagged wave, a 12-hour spread staggered. Normal software does not appear on many hosts at once - a pushed deployment (GPO/SCCM) and a mass infection look identical at this altitude, and both deserve a look. Output: fleet_waves.csv + a Deployment waves section in fleet_report.html, sorted worst-first (host count, then spread). Clock skew between hosts is real, so minutes are approximate by design. The parser-unification track (Track 3) is confirmed done since v2.94 - Convert-ToWinPath/Get-SidName/service-path-with-args resolution already cover it.

## v4.8 - SRUM analyst-completion honesty

The collection-time verdict can never include SRUM upload-egress signals (SrumECmd is analyst-side by design - net9, never shipped to endpoints), but it silently diverged from the post-Parse verdict: a fresh collection said SUSPICIOUS while -Mode Parse later said LIKELY COMPROMISED with no explanation. Now the verdict engine adds an explicit caveat when raw\sru\SRUDB.dat exists but srum_usage is absent: "SRUM network usage copied but not deep-parsed yet - run -Mode Parse with the analyst toolkit; upload-egress signals may appear then". Proven end-to-end on a real case: no-toolkit parse = SUSPICIOUS + caveat; toolkit parse = LIKELY COMPROMISED, caveat gone, R56 upload-dominant fires (3 findings). Also ships tests\test_v47.ps1 + the test_v283 task_updates pin that were missed by the v4.7 commit (worktree-green, repo-broken).

## v4.6 - Sysmon deployment support (Setup + Deploy -InstallSysmon)

Ophira can now put the single richest telemetry source on endpoints.

- **-Mode Setup** downloads Sysmon (Sysinternals live link) + the SwiftOnSecurity sysmon-config community baseline into tools\endpoint\sysmon* (packed into the Deploy tool push like the other endpoint tools).
- **-Mode Deploy -InstallSysmon** (or wizard question 5) copies the Sysmon files to each target over the existing WinRM session and runs an idempotent install script (New-SysmonRemoteInstall): sysmon -accepteula -i <config>, verifies the Sysmon64 service is Running, reports 'sysmon installed/updated' in the per-host deploy result; failures degrade to a note, never break the collection.
- Module 4.3 already parses Sysmon telemetry when present - cases collected after install gain sysmon_proc_create/network/dns/image_load evidence + EID22 DNS correlation feeding connections_dns and t-corr automatically.
- Tests: test_v46.ps1 (22 checks: install-script text, catalog entries, param/wizard/worker wiring pins); full suite green.

## v4.5 - jump-list join (user activity gains recent file targets)

LECmd's AutomaticDestinations jump-list parse (jumplist_parsed_AutomaticDestinations.csv) was collected + parsed but never rendered anywhere - the user-activity section now gains a "Recent file targets (jump lists)" table. App id resolved to a friendly label via the Explorer AppID map (Windows Explorer / Quick Access / pinned app), sorted newest-first (LastModified with CreationTime fallback), capped at 15 rows with an honest +N more (csv\artifacts\jumplist_parsed_*.csv) pointer. Profile rows (profile_list.csv, v4.3) unchanged. Tests: test_v44.ps1 gains P3 wiring pins; suite green; E2E on 20261116_205959 renders real rows (Explorer targets, Quick Access, Downloads artifacts).

### v2.94 follow-up - parse-time window time-bomb (same family as the v2.91 Defender fix)

- Re-parsing an aged case re-ran hayabusa with a RELATIVE 'last 168h' window anchored at the analyst's now - once the case was older than the window, detection re-runs returned 0 Sigma rows and the verdict silently lost its Sigma input (observed: 7-signal case dropped to 6 eleven days after collection). Also: hayabusa 4.x silently rejects --start-timeline (usage error -> 0 rows), so the explicit-window branch never worked.
- Fix: case.json now always materializes the absolute collection window (even for the relative default), and pre-v2.94 cases are anchored to their collection time on open. hayabusa is given a now-relative offset that covers the anchored span.













## v4.4 - user-activity joins + SRUM consumers chart

- Activity picture gains a Top data consumers (SRUM) card: per-app network volume, upload-dominant apps (ratio >= 50%) flagged red - exfil-shaped egress stands out next to the talker bars.
- User activity rollup gains two joins: Program runs (UserAssist per-profile counters, UEME control rows skipped) and Folder access history (shellbags, most-recent-first, user resolved from the source hive).
- Get-IpCloudClass now strips IPv4-mapped IPv6 prefixes (::ffff:a.b.c.d) so mapped addresses classify as their IPv4 counterpart at every consumer.
- tests\test_v44.ps1: 25 checks (normalization, SRUM card render + bad flag, UserAssist/shellbags fragments, structure pins).

## v4.3 - BAM attribution + profile context

- BAM (Background Activity Moderator) collection decoded properly: per-user last-execution timestamps (FileTime) for every registered binary - csv\artifacts\bam_lastexec.csv now carries User/Name/Path/LastExec and feeds the ran-as attribution in entity cards ('jsmith (BAM)'), fixing the pre-4.1 rows that stored raw FILETIME bytes as the executable name.
- Profile-list context added: csv\context\profile_list.csv (Get-LocalProfiles) maps SID -> profile path + local account name, and the ran-as resolver chain is now 4688 session map -> SID via LogonId -> BAM -> profile-list account.
- Tests: new tests\test_v43.ps1 (BAM FileTime decode, well-known-SID exclusion, ran-as chain order, profile_list export); D7a line lost during the v4.3 edit was restored (module 8.1 $dest re-created).

## v4.2 - process lineage upgrade

- New-ProcessChains now ingests Sysmon process-create edges alongside 4688 and the live PPID map; flagged binaries get per-hop command-line evidence.
- Chains gained a descendants view ("Also launched" - children per binary, deduped, capped at 6 with launch commands in the evidence trail); a flagged binary with no ancestry but with children now still produces a chain row.
- process_chains.csv schema adds Child/Parent/Children/ChildrenN columns - the crit "process lineage" lead (dead since v2.56 because it read Child/Parent) and the focus-engine instance-parent pickup now actually fire when chains exist.
- Report lineage block gained the "Also launched" column and Sysmon credit in the meta.
- New fixture suite tests\test_v42.ps1 (17 checks); version pins updated.

## v4.1 - BAM + SRUM hunt batch

- BAM last-execution evidence now feeds entity cards and hunt findings: R54 flags user-writable executables whose BAM timestamp is RECENT relative to collection (a true last-exec signal, unlike ShimCache mtime).
- SRUM per-binary traffic: R55 surfaces user-path binaries with multi-round usage; R56 flags upload-dominant egress (>=80% outbound share, capped list) as a floor-2 exfiltration candidate - gated to .exe entries outside \Windows\ (bare service names never fire).
- New derived artifact srum_app_totals.csv (per-binary sent/received/rounds/first/last seen) + "Egress heavyweights" report block; entity cards show SRUM traffic lines.
- Fixed latent ConvertTo-SafeDouble typo in the t-corr report cell (crashed report render on cases with t-corr pairs).
- New fixture suite tests\test_v41.ps1 (29 checks); drift pins updated.

## v4.0 - truth batch (parser/verdict false-positive repairs)

- R37 shimcache scrub findings now honor the Executed flag: candidates whose shimcache entry is flagged not-executed (v2.83 flag decode) are demoted to info with honest evidence text; only flag=yes entries keep medium scrub candidacy.
- BAM collection (module 8.11) fixed: decodes value NAME (the per-user executable path) + FILETIME last-exec timestamp instead of storing the raw byte blob (previous bam_lastexec.csv was unusable).
- New-service parsing (4697) bounded: Service/Binary captures stop at the next label (Service File Name / Service Type / Service Start / Service Account) instead of swallowing the whole message tail.
- R53 WinRM hunt finding repaired (bare + was parsed as PS arg separator): evidence sample + ATT&CK tag now populate.
- Recycle-bin deletions woven into master timeline (DeletedUTC recognized alongside generic *time* columns).
- Brute-force analysis: local (no-IP) failed logons no longer aggregate as one anonymous external "brute-force source".
- Sigma-storm lead filter accepts the med severity dialect (medium findings were unreachable).
- Ransomware-canary regex no longer flags every readme.txt (requires extension-lock + deletion context).
- Device-path volume resolution: \device\harddiskvolumeN mapped from amcache volume table instead of hardcoded C: (kills phantom cards on multi-volume hosts).
- New fixture suite tests\test_v400.ps1 (26 checks); drift pins updated (weave count, version 4.0).

## v3.3 - sidebar overlap fix + visual upgrade

- Fixed the sidebar physically overlapping the top bar: .nav lacked box-sizing:border-box so its 250px width + padding rendered 271px wide, sliding 21px under the top bar. Now exactly 250px, flush with the top bar edge.
- Fixed nav items being crushed: overflow:hidden on flex children set their automatic minimum size to zero, so all 31 items shrank to 17px tall with colliding backgrounds. Items now keep their full 31px height (flex:0 0 auto) and the sidebar scrolls instead of squashing.
- Nav links restructured: label + count in separate spans (flex row) - counts right-align in muted tabular numerals, long labels ellipsize cleanly instead of pushing content. Brand block, group headers and legend pinned against flex shrink too.

## v3.2 - visual bug fixes + professional polish

- Fixed horizontal table overflow (8 tables blew out the viewport by up to 370px in coverage/hunt/persistence/timeline/entities): td/th now wrap anywhere; .path cells use overflow-wrap:anywhere (break-word never reduced table min-content width). Focus report tables got the same fix.
- Fixed the scroll "overlap": topbar is now fully opaque with a soft drop shadow instead of 82%-translucent blur - nothing ghosts through when scrolling.
- Stronger active-state pill in the sidebar (gradient + inset ring), section headers upsized (h2 17->20px, h3 13.5->14.5px with more breathing room), table rows line-height 1.5 and comfier padding, stat tiles with uppercase labels and bigger tabular numbers.
- Anchor jumps now clear the fixed topbar (scroll-margin-top on every section anchor); page-wide horizontal scrollbar eliminated (html overflow-x clip).
- Responsive check: below 1100px the sidebar correctly stacks static above content.

## v3.1 - report UI polish + interaction repair

- CRITICAL JS FIX: the scrollspy edit shipped an extra closing brace inside the main report script - the whole interaction layer (theme toggle, sidebar, section filters, copy-on-click, show-all buttons, drill-downs) silently died with 'missing ) after argument list' in every v3.1 render. Caught by live browser audit; report JS now parse-verified.
- Scrollspy: live getBoundingClientRect (no stale load-time offsets), first section activates at load (initial tick dispatch), last section wins near page bottom.
- Processes: consecutive same binary+path+verdict rows collapse into one card with a PID list ('PIDs a, b, c (+N more)') - svchost/dllhost no longer render 5 identical cards; VT-link call dropped from cards (exe names never link since v2.67 - the label duplicated the name); leading \\?\ stripped for display.
- Sigma: the summary table that duplicated the drill-down one screen below is replaced by a single counts line; the drill-down remains the single browsable view.
- Entities: First/Last seen cells format through one mixed-dialect parser ('yyyy-MM-dd HH:mm:ss'); empty FirstSeen falls back to the earliest trail event; binaries with a hot lead get a 'hot lead' badge linking to Leads.
- Stack view: per-path severity coloring (suspicious paths red, benign Microsoft-appdata siblings stay neutral - the old whole-row red dyed benign rows); Windows Defender + Microsoft appdata benign-path whitelist.
- Coverage table: Importance column right-aligned tabular numerals; collected mark column fixed width.
- Snapshot: Defender signature age 65000+ days renders 'unknown'; saved-credentials/BITS tables drop a column when every row leaves it empty; timeline intro card became a compact meta line with an inline details for the deep explanation.
- Timestamps/nav: word-break -> overflow-wrap on .path/.ioc (no more mid-glyph breaks); tiles use tabular numerals; beacon tile honest color (0 = neutral, not green).

## v3.0 - curated rule packs + professional surface (world-class pass 1)

- YARA Forge integration: Setup catalog gains a 'yaraforge' entry (Neo23x0/YaraForge, conservative quality-filtered pack). Module 4.7 now scans BOTH the bundled tools\yara\rules and tools\endpoint\yaraforge as a second rules directory (per-file two-pass scan, hits merged; pack size logged at collection time).
- Report noise floor: sigma drill-down tables honor an optional per-case csv\sigma\suppress.txt (one rule title per line, # comments) - suppressed rows stay in the CSVs but leave the rendered report with a '+N hidden as routine noise' honesty note.
- Sigma drill-downs: rule title / ATT&CK tactic cells now link to the matching drill-down (a-drill data-rule) when the rule has a rendered table.
- Branding: header/tagline/nav/footer now say 'Windows Endpoint Triage Toolkit' (no 'IR toolkit' overclaim); version 3.0.
- Design v3: layered body gradient + reduced header radius, h2 accent bars, verdict hero gradient + left rail, blurred translucent topbar, nav active-state gradient rail; print styles intact.

## v2.99 - branding, tactic drill-downs, Sigma noise suppression, design v3

- Branding: "IR triage" wording replaced with "endpoint triage" across the header, help text, TUI banners and the report sidebar brand (v2.98 version-pin miss also corrected - the 2.98 commit shipped with $ScriptVersion still 2.97; version pins in tests are now prefix-based so this cannot recur).
- Findings by tactic: each alert row now links into the Sigma drill-down (same a[data-rule] pattern as ATT&CK rows) - the tactic name is no longer a dead end.
- Sigma noise suppression (report layer): tools\sigma\suppress.txt lists rule titles hidden from the report as routine noise. Shipped defaults: Credential Manager Enumerated/Accessed (1664 of 1752 events on the reference case = 95% of rendered noise). The CSV keeps every row, the verdict never used report display, and the sigma section shows a counted "hidden as routine noise" line per rule - delete a line (or the file) to bring a rule back. Get-ToolsDir guarded so fixture suites without tools do not throw.
- Fixed: sigma cap-note said "full list: csv\RuleTitle.csv" (column name interpolated instead of the CSV path).
- Design v3: body radial depth gradient, h1 24px/heavier + h2 accent-left-bar sections, gradient verdict banner with 6px level rail + 30px verdict title, translucent blurred topbar, sidebar active-item gradient + hover states, card/lead soft shadows + hover lift, gradient table headers, brighter nav items. Light-theme parity kept; print rules updated.

## v2.98 - section order unification + sibling-report parity

- Main report section order now matches the sidebar exactly (nav grouped narrative = document flow: Findings run attack..hunt contiguous, Context run logons..drivers contiguous). Previously Hunt rendered after Drivers and Entities after Hunt (historical append order) - clicking down the sidebar jumped around the page. Scrollspy, heatmap and all consumers unchanged (variables are block-local).
- Focus dossier CSS brought to v2.89+ palette parity (deep dark, blue accents, hover rows, print CSS) - was still the pre-v2.89 look.
- Fleet report CSS same parity treatment + print styles.

## v2.97 - interactive UI audit fixes (agent-browser-driven)

- Scrollspy highlighted the wrong section (grouped nav order != document order: jumping to Hunt lit 'Drivers'): spy now sorts anchor offsetTops into document order and highlights the true current section.
- Light/dark theme now persists per browser (localStorage oph_theme) and applies before first paint (no dark flash on light users).
- Focus dossier: full interaction layer added (was zero <script> in v2.95 output) - click-to-copy cells with show-all expansion (9 on the ref case), copy toast, SVG node <title> tooltips, dossier reading guide.

## v2.96 - report UI polish + visual bug fixes

- Light theme: verdict banner no longer dark-on-dark (level-tinted light backgrounds for .v4/.v3/.v2/.v1 + do-now); chips and tactic pills get light-theme colors.
- Correlated entities: verdict-first card order (HIGH outranks higher-category MEDIUM cards); duplicate "showing first N" meta removed (Add-CapNote only); account cards sorted busiest-first and SIDs resolve to DOMAIN\name (SID kept in parens).
- Sigma: severity-first sort for the top table AND drill-down cards (a high-level rule can no longer rank below low-volume low rules); hits break ties.
- Execution stacks: one path per line (the '; ' join produced giant mid-word-wrapped blobs); pathless note moves to its own line.
- Snapshot: Defender status line colorizes False / stale-signature values; stored credentials render Target/Type/User columns (was a raw Name=Value dump); App focus switches resolve SIDs to DOMAIN\name.
- Activity picture: hour axis labels (00/06/12/18) under the heatmap grid - hover-only counts left it unreadable.
- Lead cards: duplicate evidence chips deduped (Select-Object -Unique).
- Suite: test_v256 9c pin re-cut (Add-CapNote note), test_evidence_index fixture fixed to the real cmdkey schema (Target,Type,User).

## v2.95 - collection expansion + robustness (batches E + D8)

- New evtx exports: WMI-Activity/Operational (5857/5860/5861), Windows AppLocker (8002/8003/8004 + 8001 EXE dll, 8006/8007), Microsoft-Windows-WinRM/Operational (91/163), Security NTLM (8001/8002) + Schannel (36880/36888), Microsoft-Windows-Bits-Client/Operational (59/60), Microsoft-Windows-WDAC/Operational (3076/3077). New module 4.14 parses them into wmi_activity.csv, applocker_events.csv, winrm_events.csv, ntlm_events.csv, bits_events.csv, wdac_events.csv (honest 'source absent' when the log does not exist).
- Defender posture: module 6.5 reads Defender preferences (ASR rules + actions, tamper protection, real-time behavior) into defender_posture.csv; report snapshot gets a 'Defender posture' h3 with per-rule pass/fail chips.
- Robustness: Invoke-NativeTool gained -TimeoutSec (default 900; kills hung child + logs 'timeout'); winpmem memory capture now goes through Invoke-NativeTool; security auth parsing no longer locale-fragile (NTLog parse via invariant parse with en-US fallback).
- Coverage table: +2 rows (secondary security logs w3, defender posture w2) - 33 entries / 175 weight. Verdict coverage honesty updated; A7 test math re-derived (76% uncovered scenario).
- Collection index + evidence index + coverage pages include the new artifacts; supertimeline weave unchanged (new sources stay standalone CSVs until signal demand).

## v2.94 - joins and parsers

- One path normalizer: Convert-ToWinPath strips \?\?, \\?\, \Device\HarddiskVolumeN and \Volume{...} prefixes everywhere (entity correlation, loldrivers, exec stacks, SRUM display) - device-path evidence used to fall out of joins or show as raw mapper paths.
- Sysmon EID 3 now captures DestHostname + direction (INBOUND), EID 13 captures Details + User, EID 1 captures bare SHA256 Hash + ParentCommandLine - deeper joins when Sysmon is installed.
- Sysmon process creates join the entity story: bare SHA256 hashes land on the binary card and each capture becomes exec evidence.
- Services with arguments now become entities (argument-splitting + drive-letter resolution); relative driver paths are skipped honestly with a count instead of silently ignored.
- SIDs resolve to DOMAIN\name (rdp_client_targets, autoruns HKU, BAM) so SID-keyed evidence joins the same account card; unresolvable SIDs are skipped.
- Recycle bin  records parsed (original size + delete time + owner SID); recyclebin/shellbags/jumplists added to coverage so missing artifact folders are visible in the coverage math.
- Collectors fixed: services StartMode/State via CIM, drivers via Get-CimInstance Win32_SystemDriver, recyclebin per-drive, ExecStacks prefetch run window 0..7, ::ffff: mapped IPv6 stripped at both ends, IIS logs parsed as UTC + labeled.
- loldrivers: relative/unresolvable driver paths skipped with a logged count instead of crashing the hash check.
- psort/log2timeline run through Invoke-NativeTool (console-less, consistent error handling).
- tests\test_v294.ps1: 38 new checks (D-group coverage); suites v214/v218/v241/v264/v284 updated for the new helpers.

## v2.93 - honest counts

- Nav sidebar: counts are labeled as evidence inventory (tooltip + sidebar legend: 'counts = evidence collected; sections show capped views') so 'Sigma (302)' can't read as '302 rows below'.
- Every capped section now states its cap: 37 tables/details render 'showing first N of M' with the source CSV named when truncation happens (leads, entities, sigma, persistence, snapshot, timeline, hunt, focus dossier).
- Entity trail + account trail + dossier trail say 'showing N of the matching event(s)' instead of reporting capped views as totals.
- Entity cards: empty First seen falls back to 'earliest trail event <stamp>'; 'not captured (process auditing off)' renders once as a section-level note instead of 12 times per card.
- Sigma stamps: hayabusa ' +00:00' suffix trimmed at import (tables + drill-downs + CSV agree).
- Timeline noise: the v2.82 cmdletization filter extended to the other two boilerplate forms (Cmdletization.GeneratedTypes, bare ParameterSetName parameter lists).
- test_v278 nav checks updated for the title attribute.

## v2.92 - interaction rebuild

- Full-value story: every long value (command lines, paths, script blocks, sigma drill rows) renders as preview + client-side 'show all' toggle in the same cell (span-swap architecture; re-renders keep buttons). Click cell = copy full value with honest toast + execCommand fallback; top-bar toggle expands/collapses all; printing always carries full text. Double-click expand removed (was a no-op and double-fired copy).
- Clipboard honesty: copy actions report real success/failure (navigator.clipboard + execCommand fallback path), never a fake 'copied'.
- Focus report (post-review rebuild): search box + per-source filter + row expansion for truncated execution details, SVG nodes carry <title> tooltips, literal '<br>' rendering bug fixed.
- ATT&CK evidence rows now print (hidden rows included in print CSS).
- Sigma drill-down re-renders preserve show-all buttons and carry data-prevn so expand/collapse matches the 300-char preview.
- +26 checks in tests\test_v292.ps1; 28 suites updated for the new clip-cell architecture.

# Changelog

## v4.8 - SRUM analyst-completion honesty

The collection-time verdict can never include SRUM upload-egress signals (SrumECmd is analyst-side by design - net9, never shipped to endpoints), but it silently diverged from the post-Parse verdict: a fresh collection said SUSPICIOUS while -Mode Parse later said LIKELY COMPROMISED with no explanation. Now the verdict engine adds an explicit caveat when raw\sru\SRUDB.dat exists but srum_usage is absent: "SRUM network usage copied but not deep-parsed yet - run -Mode Parse with the analyst toolkit; upload-egress signals may appear then". Proven end-to-end on a real case: no-toolkit parse = SUSPICIOUS + caveat; toolkit parse = LIKELY COMPROMISED, caveat gone, R56 upload-dominant fires (3 findings). Also ships tests\test_v47.ps1 + the test_v283 task_updates pin that were missed by the v4.7 commit (worktree-green, repo-broken).


## v2.91
- Master timeline timezone truth (A1): Z-less tool stamps (PECmd/LECmd/AmcacheParser/MFTECmd/RBCmd/SBECmd/IIS/W3C/browser) were parsed as analyst-local and shifted -3:30 vs the event-log rows already UTC - the chronology was split-brained and mis-sorted. New `$addUtc` path (AssumeUniversal) + per-source `-IsUtc` routing on all 12 UTC-dialect weaves; mixed-source sorts and +/-30min windows are now coherent.
- Defender fresh/stale time-bomb (new find during E2E): the 'active or in log window' cutoff used the ANALYST's wall clock - regenerating a case 3 days after collection silently flipped 3 fresh detections to stale and dropped the verdict SUSPICIOUS -> NO EVIDENCE OF COMPROMISE. Cutoff now anchors at case.json StartedUTC (collection instant), fallback Get-Date for legacy cases.
- R37 ShimCache order-violation gated to pre-Win10 caches (A3): Win10+ ('10ts' signature) records carry file mtimes in insertion positions - the check flagged 54% of a healthy Win11 case as timestomping. Order check now runs only when no 10ts signature is present; scrub-survivor check unchanged.
- R38 hour-of-day stacking (A2): buckets normalize naive-UTC sources to UTC (was: mixed clocks), 'first seen' = earliest stamp per binary (was: first CSV row to win the dedupe race), finding text says 'UTC' + warns the endpoint timezone may differ.
- Get-IpCloudClass most-specific-first (A4): microsoft blocks shadowed google (34.64-127, 104.196-247, 199.36-159), akamai (104.64-127) and cloudflare (103.21-22, 198.41-64) ranges; specific overrides added ahead of the broad rules.
- Get-DomainProvider user-hosting platforms removed (A5): evil.github.io -> 'microsoft', anything.pages.dev -> 'cloudflare' attribution is meaningless on free hosting; those suffixes no longer classify. Real MS-operated infra (github.com/usercontent) still microsoft.
- Coverage honesty (A6): 'Execution artifact spine' now accepts execution_timeline.csv (endpoint packages carry chainsaw shimcache output, not shimcache.csv) - that artifact spine never read as covered before.
- Tests: tests\test_v291.ps1 (28 checks - dialect splits, 10ts gate, earliest-stamp buckets, specific-first IP, provider removals, wiring); test_v281b/c TZ expectations updated (local-parse lies removed); pins updated.

## v2.90
- Focus engine: ports no longer expand as new terms - shared-by-design ports (proxy listeners like 10808, ephemeral client ports) bridged unrelated processes and made dossiers drift (xray.exe pulled in every proxy client + browser/steam junk via port 10808); indicator ports still match exactly
- Dossier trail is indicator-scoped: only rows mentioning the indicator leaf, its own path leaves or its hashes - expansion-discovered relations stay on the entity cards instead of reading as unrelated garbage
- User activity rollup: account rows key on the account LEAF so 'DOMAIN\\user', bare 4688 accounts and the C:\Users\\<user> profile bucket merge into one row (display keeps the domain-qualified name); 'last seen' compares parsed timestamps instead of text (PM events no longer lose to lexically-greater AM text)
- Version bump v2.90; new tests\test_v290.ps1 (engine port-bridge brake proven on a synthetic xray/firefox fixture + rollup merge/ticks logic)

## v2.89
- Report UI overhaul wave 2: grouped sidebar (Overview/Findings/Context/Host state/Reference) with scrollspy active-section highlight, collapsible via hamburger (state remembered)
- At-a-glance stat tiles under the verdict banner (high/medium findings, flagged processes, hot leads, sigma alerts, beacon candidates, caveats) - severity-colored only when non-zero, each tile jumps to its section
- Deepened palette, row hover, focus-visible outlines, selection color, reduced-motion support
- Version bump v2.89; drift-pin test updates (v266 nav extraction + grouped-order pin, v267 window, v278 nav extraction)

## v2.88
- **Correlation wave (report + engines)**: binary entity cards gain Company/Description, merged `live at flash: PIDs a, b` evidence, per-source evidence diversity caps and HIGH-first sort; leaf-identity merge joins same-hash copies under one card; duplicate-name cards carry a verify-by-hash hint; account-activity and remote-endpoint cards get their own master-timeline trails; connections (with DNS-resolved domains) now woven into the supertimeline.
- **Ran-as attribution**: every binary card shows the accounts that ran it, resolved via the 4688 -> 4624 logon-session map (honest `not captured` when process auditing is off).
- **Optional plaso deep timeline**: `-PlasoTimeline` runs log2timeline/psort over the case's evtx exports and merges the result into the master timeline (analyst-side, tool auto-detected; report shows a how-to hint when absent).
- **Focus dossier trail**: the dossier indicator's master-timeline mentions render as a table above the entity groups.
- **Report polish**: hunt findings severity rails (colored dot per row), one-line section intros (leads/logons/entities/snapshot/timeline), User activity + Posture nav entries, entities section renamed `Correlated entities`, PID-only talker cells resolve names from processes.csv, stack view version-dir collapse + benign-path whitelist + suspicious-first sort.
- **Housekeeping**: SRUM module now runs in the Quick preset; release workflow marks new releases as pre-release (v2.85 stays Latest until the overhaul is blessed); repo renamed to jsmith4lx/Ophira with DFIR topics.

## v2.87
- **TaskCache false-positive storm fixed (274 false HIGHs -> honest info row)**: the v2.86
  collector read TaskCache GID/SD values with GetValue on keys returned by Get-ChildItem -Recurse
  without re-opening the key handle, so an elevated run could still get all-null values; every
  task then looked SD-stripped AND orphaned. Collection now re-opens each key (GetValue fixed),
  distinguishes VALUE-READ-DENIED from true null, and records TreeGidCount + TaskCount per hive
  snapshot; consumers gate orphan conclusions on tree-link data being present (tree-blind case
  renders one aggregated 'Unverifiable TaskCache entries' info row instead of storming).
- **R45 semantics corrected**: SD stripped + Tree-linked = HIGH (real hidden task); SD stripped +
  no tree data at all = unverifiable (info, aggregated); orphaned-with-SD = LOW ghost task, capped
  at 5 rows + '+N more'; the orphan verdict door (weight 2) is gone - orphans alone can no longer
  move the verdict.
- **Hunt-findings storm guard**: every rule+severity combination is capped at 15 report rows with
  one aggregated '+N more' info row - a single noisy rule can no longer flood the report or drag
  the verdict (R29's internal cap now feeds the guard, 40 -> 15 + '+25 more').
- **Scheduled-task flag noise tightened**: \\Microsoft\\ task paths are exempt from the
  suspicious-interpreter flag; vendor tasks (ASUS/Realtek-style authors) no longer flagged for
  authorship alone - they stay listed in the full tasks table.
- E2E: storm case OPHIRA_..._20261029 verdict LIKELY COMPROMISED -> SUSPICIOUS (hunt 292/274-high
  -> 19/0-high); baseline case 20261028 verdict unchanged (SUSPICIOUS 86%, 21/29, 6 signals).

## v2.86
- **Report shell overhaul (additive)**: the report renders in the approved redesign shell - fixed
  sidebar nav (same anchors + counts, max-width fallback for narrow windows), fixed topbar with
  Light/Dark theme toggle, Show-full-values toggle and Print button; all existing sections, class
  names, filters, drill-downs and print behavior preserved.
- **Activity picture section (new, after the verdict)**: 7x24 weekday-hour event-density heatmap
  built from the master timeline (sqrt-scaled color levels, hover per-cell counts, honest empty
  state when no timestamped rows); hunt-finding severity mix bar; top public talkers bar rows with
  red fill when the DNS/provider attribution is unknown - the unknown-provider C2 pops before any
  table is read.
- **Light/dark themes + density**: CSS-variable palette with a light override; print CSS keeps the
  full-value expansion and drops chrome (nav/topbar/buttons).
- Verdict/E2E unchanged: same verdict, signals, coverage on the reference case (SUSPICIOUS 86%,
  21/29, 6 signals, 3 caveats).

## v2.85
- **Recon sessions (R51, derived)**: `New-ReconSessions` clusters discovery-tool executions
  (whoami/net/net1/nltest/quser/qwinsta/tasklist/systeminfo/ipconfig/nslookup/arp/netstat/nbtstat/route/wmic/klist/dsquery/csvde/ldifde/adfind/dsacls/vaultcmd/driverquery/reg/sc + AD PowerShell cmdlets) from 4688 + Sysmon EID 1 + PowerShell 4104 into 15-minute sessions
  (the SANS-2017 'recon-scan' adapted to one host). A burst of 4+ DISTINCT tools in one
  session is hands-on recon: medium hunt finding, floor-2 verdict signal; 6+ tools is a
  floor-3 signal. 2-3 tool sessions stay report-only. -> `csv\recon_sessions.csv`
- **Temporal execution correlation (t-corr, derived)**: `New-TCorr` seeds from every
  medium/high hunt finding and ranks other executions within +-30 min (weight =
  exp(-delta/10 min), 0.1 floor) over amcache FileKeyLastWriteTimestamp + prefetch run
  history + 4688/Sysmon process creation. Pairs implying each other (both weights >= 0.5)
  are flagged **bidirectional** - look there first. Analytics view, no verdict impact.
  -> `csv\exec_tcorr.csv`
- **Hunt rule R51** 'Recon tool burst' (T1087): medium 4-5 tools, high 6+; verdict gets
  dedicated Add-Signal doors (2 / 3) so the huntHi catch-all cannot double-count.
- **Report (hunt section)**: two new h3 blocks - 'Recon sessions - clustered
  discovery-tool activity' (top 8, severity classed) and 'Temporal execution correlation
  (t-corr)' (top 15, bidirectional bonds highlighted) + honest empty states (blind without
  4688 command auditing / Sysmon EID 1; t-corr needs seeds + timestamped execution
  evidence). Nav Hunt count includes both artifacts.
- **Internal**: regen now 22 steps ('recon sessions' before hunt findings, 'temporal
  correlation' after); CsvCatMap + anchor + desc/emptyWhy maps extended; leftover
  DBG-EXECSTACKS debug line removed; tests: new test_v285.ps1 (33 checks), v267 window
  6505..7150, v279 counts 42/22, v280a variable-severity 7 with dedicated-door pin,
  v283/v284 version pins.

## v2.84
- **Execution stacks (R49, derived)**: `New-ExecStacks` builds two stack views from
  amcache + shimcache_exec + prefetch: one name -> every path it executed from
  (`csv\derived\exec_stacks_byname.csv`) and one folder -> every name executed from it
  (`exec_stacks_bypath.csv`). Device paths (`\device\harddiskvolumeN`) normalize to `C:`,
  prefetch (no reliable path) buckets under `(unknown path)`. New hunt rule R49 flags
  system binaries (svchost/lsass/csrss/services/winlogon/smss/wininit/taskhost/dwm)
  executing from anywhere outside `Windows\System32*` as HIGH (T1036, verdict catch-all)
  - the SANS-talk misplaced-svchost case. The by-path view surfaces staging folders
  (3+ executables from one user-writable dir) in the report.
- **Known-bad name pattern pack (R50)**: 24 curated regex patterns (mimikatz family,
  tunnelers, webshell names, RAT families, double extensions, `svchost.exe.NNN` suffixes,
  Cyrillic/fullwidth homoglyphs, hex-blob names, ...) scanned over every execution
  artifact name/path column. Findings carry per-pattern severity + why; deduped per
  name across sources so amcache + prefetch hits collapse into one row.
- **Investigation-window time-stacking**: with `-After`/`-Before` (or the focus dossier's
  TimeWindow), `New-ExecStacks` also emits `exec_window_ratio.csv`: executions inside vs
  outside the window per file - files that ONLY ran inside the window bubble to the top
  (the SANS talk's investigation-mode trick). Without a window the step logs honestly
  that it skipped (a made-up window would fabricate signal).
- Report: new timeline-section blocks for the stack views + window ratio (stack view
  cards, suspicious-path crit classing, honest no-window note); hunt-section wiring for
  R49/R50; regen pipeline now 20 steps (stacks run before hunt findings so R49 reads
  fresh CSVs).
- **Fixes from the v2.84 E2E**: (1) R49 no longer treats prefetch's path-less
  `(unknown path)` bucket as misplacement evidence (it false-high'd every prefetch-only
  system binary on the reference case) and accepts `C:\Windows` root as explorer.exe's
  real home; (2) `Invoke-ParseMode`'s local `$before`/`$after` CSV counters renamed to
  `$csvBefore`/`$csvAfter` - PS variables are case-insensitive, so `$before` shadowed
  the script's `-Before` window parameter for the whole analyst-parse subtree (any
  `-Before` passed with `-Mode Parse` silently became the CSV row count);
  (3) `New-HuntFindings` R1/R36 `Test-Path` probes got `-ErrorAction SilentlyContinue`
  so non-admin parses no longer wrap access-denied stderr into a fake exit code.

## v2.83
- **ShimCache executed-flag decode (R44, derived)**: `New-ShimcacheExec` decodes the
  trailing 4-byte execution flag chainsaw leaves null on Win10+ records (data\[-4..-1]
  little-endian dword: 1 = executed, 0 = not) with the `executed` JSON field taking
  precedence when present. Output: `csv\timeline\shimcache_exec.csv` (880 entries decoded
  on the reference case: 213 yes / 639 no) and a report timeline block of not-executed
  entries. Honest about the caveat: right-click context-menu entries record as executed,
  and flag = 0 is NOT proof of non-execution.
- **Hidden/orphaned TaskCache tasks (R45)**: module 2.3 walks
  `HKLM\...\TaskCache\Tree` (GUID -> task path map) and `HKLM\...\TaskCache\Tasks`
  (SD value presence) and flags tasks whose Tasks SD value is missing (hidden from
  schtasks/GUI - HIGH, T1053.005, verdict floor 3) or whose GUID has no Tree link
  (orphaned - medium). Pairing with 4698/4699 events shows install-and-strip.
- **Task deletion capture**: module 4.1 parses TaskScheduler/Operational EID 4699
  ("deleted task ... for user ...") into `csv\task_deletions.csv` (also collected as
  `TaskScheduler_Operational.evtx`) and weaves deletions into the master timeline.
- **ntds.dit access scan (R46)**: module 4.10 parses Application-log ESENT EIDs 325/326
  mentioning ntds (credential-theft via copy) into `csv\esent_ntds.csv`; non-backup
  pattern access = HIGH (T1003.003, verdict floor 3), backup-engine pattern (wbengine/
  VSS) = informational. All consumers text-compare `BackupPattern` ('True'/'False'
  strings survive CSV round-trips; PowerShell treats 'False' as truthy).
- **RADAR evidence of execution (R47)**: module 5.2 reads
  `HKLM\SOFTWARE\Microsoft\RADAR\Heap Leak Detection\DiagnosedApplications` - an
  overlooked execution artifact valuable on servers without prefetch (key LastWriteTime
  = executed on or before). Rows -> `csv\radar_exec.csv` + report snapshot block.
  New `Get-RegKeyLastWrite` helper (P/Invoke RegQueryInfoKey - the PS 5.1 registry
  provider does not expose LastWriteTime).
- **AppSwitched FeatureUsage (R48)**: module 5.2 reads per-user
  `...\Explorer\FeatureUsage\AppSwitched` switch counters -> `csv\appswitched.csv` +
  report snapshot block (weak recency signal, no timestamps - documented as such).
- Report persistence section gained Task-cache anomalies / Task deletions / ntds.dit
  blocks; verdict gains dedicated floor-3 signals for hidden tasks and non-backup ntds
  access; regen is 19 steps. E2E on the reference case: verdict unchanged (SUSPICIOUS
  86%, 6 signals) - all new rules correctly silent on a clean-enough host.
- Test-support fixes: R1/R36 evidence-path probes now pass `-ErrorAction SilentlyContinue`
  (Access-denied noise on Program Files probing also broke the exit code); test stubs
  updated for the new module helpers.

## v2.82
- **DNS connection attribution (derived)**: `New-ConnectionDns` joins every public
  connection to the collected DNS resolver cache (`dns_cache.csv`), walks CNAME chains
  (alias -> target -> A record, up to 5 hops) so each remote IP shows the real domain plus
  the full alias path; provider classification now ALSO consults the resolved domain suffix
  (`Get-DomainProvider`, 60+ suffixes across microsoft/amazon/google/cloudflare/akamai).
  Output: `csv\connections_dns.csv` (rebuilt on every regen/Parse), a `Resolved (DNS)`
  column in the report network table (hover for the CNAME chain), and the triage lead no
  longer fires for IPs whose resolved domain belongs to a known provider. Honest about
  absence: rows with no cache entry say so (resolver TTLs expire; Sysmon EID22 gives full
  coverage when deployed).
- **Azure IP fills**: `Get-IpCloudClass` gains 4.208.0.0/12 (a 4.213.x svchost connection
  surfaced as "unknown provider" on a real case), 13.64.0.0/11 and 13.96.0.0/13.
- **Focus dossier fixes**: entity-group hash cells no longer repeat `Hashes[0]` on every
  row (per-group hash now travels in `focus_terms.json` EntityGroups and renders per path);
  hash cells are algo-labeled (`SHA256:`/`SHA1:` - amcache stores SHA1, which used to
  render under a SHA256 header); group hashes now merge from `process_hashes.csv` AND
  `yara_scanned.csv` AND `amcache.csv` (previously only process_hashes, empty on most
  cases); `focus_instances.csv` Lineage exports as `a <- b <- c` instead of the literal
  `System.String[]`.
- **Master timeline noise**: EID 4104 scriptblock rows whose text is CDXML proxy
  boilerplate (`__cmdletization_*`, auto-logged by Get-NetTCPSetting and friends) are
  dropped from the supertimeline (185 of 439 powershell rows on a real case).
- **CI fixes**: `New-CaseManifest` canonicalizes `ForDir` to its long path before the
  relative-path substring (8.3 TEMP paths on GitHub runners - `C:\Users\RUNNER~1\...` vs
  long `C:\Users\runneradmin\...` - cut mid-path; root cause of the runner-only I3
  failure since v2.80); the release workflow is idempotent (re-runs update the existing
  release instead of failing with "same tag name already exists").
- Roadmap: dropped the offline/mounted-image triage item (not planned).

## v2.81
- **Cache analytics pack** (ShimCache/AmCache temporal analytics): three new
  hunt rules + one report visual.
  - **R36 Lookalike system binary (Levenshtein near-name)**: executed names
    from amcache / prefetch_parsed / processes / bam_lastexec are matched
    against 20 critical system binaries (svchost.exe, lsass.exe, ...) at
    edit distance 1-2 (classic DP helper, registered in SharedFunctions so
    pool workers have it). A signed copy in a system dir is skipped;
    user-writable path or uncheckable signature = high (verdict-worthy,
    strong signal); anything else low. Cap 12.
  - **R37 ShimCache order violation + scrub survivor** (report-only,
    T1070.006): out-of-order last-modified times in the ShimCache cache
    order flag timestomping/cache manipulation (one aggregated row); an
    executed user-writable path with zero corroboration in amcache /
    prefetch / bam flags possible cache scrubbing (cap 6).
  - **R38 Off-hours execution burst + Mass binary staging** (report-only,
    low): hour-of-day buckets over first-seen binaries across amcache,
    prefetch, 4688 and Sysmon EID 1 (first-seen per binary, deduped across
    sources); >= 8 distinct binaries in one off-hours bucket (20:00-06:59)
    or >= 10 first-seen .exe in any hour fires a context row. The report's
    hunt section gains a pure-HTML 24-bar hour-of-day histogram (no JS,
    same dedupe rule, dark/print-safe via existing classes).
- E2E (real WIN11 case): verdict SUSPICIOUS rank 2 (92%) stable; hunt
  findings 23 -> 41 - R36 emits 3 high (LECmd/PECmd/RBCmd forensic parsers
  in user-writable paths, distance-1 near-names of cmd.exe) + 1 low (csc.exe
  signed, correctly downgraded), R37 finds a 152-entry cache-order violation
  and 6 scrub survivors, R38 fires 2 off-hours bursts + 5 staging hours;
  hunt signal 3 -> 4 fired rules.
- Tests: new test_v281a/b/c (76 checks) + retargets (v267 window, v279
  trace count, v280a/v280d list pins), full suite green.

## v2.80
- **Verdict truth + report integrity** (executed as four reviewed worker batches + controller; E2E on the real WIN11 case: verdict SUSPICIOUS rank 2 held with 4 signals, down from 5 - the phantom tamper signal is gone, coverage 24/29 (92%))
  - **Log-tamper verdict honesty**: the verdict's security-log-gap tamper check and the CleanCheck Log-integrity twin key on `clear` only - a benign 6006 "Event logging STOPPED (shutdown)" row can no longer manufacture a weight-2 tamper signal on every host that ever shut down cleanly; real 1102/104 clears unchanged (wording now "no security log clear events found")
  - **Verdict regex alignment**: `Admin-share staging` -> `Admin-share` so R12's high finding actually matches the high-precision regex, and R33 `Sysmon configuration changed` joins it (the hunt-table prose no longer documents a report-only carve-out); a two-way drift test pins all 20 literal + 4 variable-severity rule names against the regex
  - **R29 seen-list split**: high and medium findings keep separate dedupe memories (20 / 40) with over-cap `continue` - a medium flood can no longer evict high rows from the seen-set
  - **Authenticode-first severity**: the signature probe runs before the R4/R15 branch chain wherever the file exists on disk; HashMismatch = HIGH outside user-writable paths / MEDIUM inside Downloads-style paths; NotSigned unchanged; a missing file downgrades Downloads-only findings
  - **CGNAT is not public**: 100.64.0.0/10 no longer counts as a public IP for internet-facing checks
  - **LSASS access allowlist**: LSASS access hunt rows now require a non-system source process (drive-agnostic system-dir match), killing pinned system-tool noise
  - **R3 system-dir predicate**: the C:-only system-dir regex site aligned with the drive-agnostic one (`(?i)^[a-z]:\\windows\\(system32|syswow64|sysnative)\\`)
  - **Save-Rows union schema**: a later append with different columns keeps every column ever seen (first-seen order, missing cells empty strings, null-row guards) - a 4768-first Security log no longer silently drops 4769's PreAuth column, a 4662-first ds_access keeps ObjectDN
  - **Report accuracy**: honest tail caps on truncated timeline sources (weave 5000 / exec 3000 / newest-first / total 120000, stated in the timeline card); `showing first 60 of N` on truncated table cells; unknown endpoint-admin parses get a caveat instead of the elevation penalty; `New-Package` writes `case_manifest.txt` and analyst repacks gain an `ANALYST-PARSED:` custody line with refreshed hashes without breaking PACKAGE SHA256 semantics; real counts instead of placeholders; supertimeline CSV path fixed; same-named Sigma rules keep distinct drilldowns via `_2`/`_3` key suffixes (one map built from unfiltered rows shared by drilldowns, leads and ATT&CK); every timestamp sort runs on `Get-InvariantDate` (locale-proof); `ConvertTo-HtmlEsc` escapes single quotes
- Tests: new `tests/test_v280a-d.ps1` (16+12+35+24 = 87 checks); retargets in test_v264/test_v220/test_v242/test_v256/test_v259/test_v266/test_v270/_casehelpers/test_v267; `test_ntfs_module` time-bomb fixture made run-relative; full suite green

## v2.79
- **Tool debuggability - every number can be traced to its source** (executed as one batched task with review; zero behavior change to findings/verdict/coverage outputs - logging/summary/docs only; E2E on the real WIN11 case: verdict byte-stable, `R4: 25 download rows x 1485 exec rows -> 1 finding (1 medium)` in one log line)
  - **Rule + verdict traces** (T12): one `Write-CaseLog` line per hunt rule R1-R35 - input source + row count in, findings out with severity split, gate decisions on skips (a watermark on the findings delta means trace counts can never drift from actual emissions); one line per verdict signal add and per coverage miss with its weight; always in `collection.log`, console at Verbose (Quiet still suppresses console only); worker file-only override untouched
  - **Regen step summary** (T13): `Invoke-RegenerateOutputs` ends with a 17-step `[regen]` block in the v2.69 RUN-detail shape - `<step> .. <producer> -> <output> N rows in X.Xs` (FAILED/0-row honesty flows through from Save-Rows' recorded outcomes; a stale file from a previous parse can never claim this run wrote it)
  - **Debug cookbook** (T13): `-Mode Help` + README gain "DEBUGGING A SUSPICIOUS NUMBER" - claim -> CSV -> producer function -> log line for every report number, plus the 0-rows-is-blind rule
- Tests: new `tests/test_v279.ps1` (33 checks - trace polarity incl. gate decisions, verdict signal + coverage-miss traces, output-INVARIANCE assertions proving zero behavior change, regen summary shapes incl. FAILED path, cookbook presence); 5 pins retargeted in test_v221/v226/v249/v270/v267; full suite green

## v2.78
- **Navigation polish - the report tells you where the evidence is before you jump** (executed as one batched task with review + fix round; E2E on the real WIN11 case: verdict byte-stable SUSPICIOUS rank 2)
  - **Case draft collapses**: the embedded auto-written draft renders inside `<details><summary>Case draft (auto-written - paste into your report)</summary>` - the wall of text stops competing with the banner; the standalone `case_draft.txt` still ships, and printing auto-expands it (v2.63 beforeprint)
  - **Nav counts**: every jump-nav section shows its row count (`Logons (1644)`, `Hunt (23)`, `File system (5287)`) or `(none)` for empty sections - all counts come from reads hoisted to the report top (the section bodies now share them; net zero new IO); includes the review-found restoration of the `credential_sweep` hoist whose deletion would have silently dropped the Credential exposure sweep table from every report (pinned by a populated-fixture check)
  - **Honest cap label**: the Processes heading states `showing 30 of N` only when truncation happened
  - **Recommendations link**: the banner's "Do now" block links to the full Recommendations section (anchor renders unconditionally)
- Tests: new `tests/test_v278.ps1` (36 checks - draft wrapper + txt persistence + print safety, link/anchor resolution, nav counts populated + `(none)` polarity incl. the credSweep restoration pin, cap-label polarity); retargets in test_v231/test_focus/test_v267 (exact-text nav pins, drift window); full suite green

## v2.77
- **Truth and scanability - the banner stops rounding the corners** (executed as one batched task with review + fix round; E2E on the real WIN11 case: verdict byte-stable SUSPICIOUS rank 2, 23/29 sources)
  - **Coverage honesty**: the banner now shows BOTH numbers in one honest shape - `80% weighted (23/29 sources, 6 missing)` (the old bare `80%` was weighted coverage that read as a source fraction); the coverage table's `Weight` column is retitled `Importance` (it described source value, not verdict weight - the collision with signal weights confused the read); the confidence bar, banner text, and footer all share one rounded percent (the old banner printed `95.6%` beside a `96%` bar)
  - **Provenance**: the report header states who did what - `Collected by Ophira v2.66 | Rendered by Ophira v2.77 | Preset Standard | Window ...` read per-field from `case.json` (collector version finally visible on analyst-rendered reports; missing fields omit their segment; empty CaseID falls back to the case folder name instead of `Case: unknown`); window stamps normalize ISO-Z case.json values through PS 5.1's JSON date coercion to `yyyy-MM-dd HH:mm` UTC (the naive string interpolation rendered culture-local wall-clock labeled UTC on real explicit-window cases)
  - **Signals readable**: verdict-banner signals sort by weight desc / count desc / name (deterministic, ties broken by key); the `[w1]`-`[w4]` chips become plain language - `near-certain / strong / corroborating / context` (w0 rows stay in the grey `Noted` group, labeled `noted`); verdict.json integers unchanged
  - **Hunt signal wording**: `Hunt techniques (3 fired) x3` -> `3 rules / 3 findings` in the banner (rules vs findings ambiguity dead; verdict.json keeps the canonical signal name)
  - **Hunt evidence stamps**: leading locale stamps (`10/12/2026 7:43:01 AM: ...`) in hunt evidence cells normalize to `yyyy-MM-dd HH:mm` - anchored to the leading stamp only, InvariantCulture parse with verbatim fallback (quoted command lines and mid-text dates untouched, both polarities pinned)
- Tests: new `tests/test_v277.ps1` (45 checks - coverage both-numbers shape + Importance header, provenance segments incl. the real ISO-Z writer shape and per-field fallbacks + XSS smoke, sort order with tie-breaks, rank-label mapping incl. w0, rules/findings wording with negative, stamp-normalization polarity); retargets in test_v264/v266/v267/v268/v270 (wording pins, folder-fallback regex, drift-window recalibration); full suite green

## v2.76
- **Hunt finding precision - the report leads with what is real** (executed task-by-task with per-task reviews; E2E on the real WIN11 case: 47 hunt findings -> 23 = 3 high + 1 medium + 19 collapsed, verdict byte-stable SUSPICIOUS rank 2, the benign 7-Zip installer leaves the leads - top leads are now the encoded-command proxy-execution and the renamed svchost LOLBin, hunt signal counts 3 named events instead of 7)
  - **R4 Downloaded then executed**: execution evidence matched by normalized FULL path (parent+leaf) - leaf-only fallback fires solely when the download row carries no directory (the old leaf match turned any same-named binary elsewhere into a false lead); findings dedupe per target path (the real case's duplicate 7-Zip rows collapse to one); severity now reads the path and the Authenticode signature: high staged outside `\Downloads\` or unsigned in Downloads, medium when signed or not checkable (old case, file gone) with the evidence text stating which case applied; the exec-evidence probe reads AmcacheParser's real `FullPath` column (the gate E2E caught the release candidate losing all R4 findings to the missing column); `Test-Path`/signature probing only when the target exists, try/catch-wrapped, and a no-directory row never probes the analyst's CWD (medium by rule)
  - **R15 File creation time changed (EID 2)**: skip copy/extract images - `explorer.exe`, `7z*`, `winrar*`, `rar`, `robocopy`, `xcopy` AND `msiexec` (the real case's 10 rows were all MSI installs writing package-embedded timestamps); dedupe per target before the 10-row cap
  - **R22 timestamp anomalies**: Amcache/MFT/EID2 joins keyed by full path (`FullPath` -> `Path` fallback) - kills the `MpCmdRun.exe` leaf-collision false positive; split into `future file birth` (medium), `birth attribute skew` (low - the `$Si`-vs-FILE_NAME skew normal for extracted archives), `execution predates birth` (medium, full-path match required); mediums emit before the low rows so caps cannot crowd them out
  - **R28 Cross-process injection**: severity ladder - `<unknown process>` target -> low; both ends protected `\Windows\` processes (not LSASS) -> low (the real case's `dwm.exe -> csrss.exe`); LSASS target or user-writable source/target -> high; other pairs -> medium; evidence names the tier reason
  - **R13 Discovery command storm**: machine accounts (`*`-suffixed), SYSTEM, LOCAL/NETWORK SERVICE -> low with a machine/system-context note; normal-user storms -> low (the real case's "storm" was Ophira's own collection commands under `WIN11$`); the count/distinct gate still suppresses single commands
  - **Hunt table**: heading shows `N high / M medium / K informational`; high+medium in the main table, low/info collapsed under `<details>` with the same row renderer (the 28-row timestamp wall left the default view; nothing deleted - `hunt_findings.csv` and print keep everything)
- Tests: new `tests/test_v276.ps1` (48 checks - R4 path polarity/dedupe/severity incl. a real signed-binary signature exercise, R15 skip polarity, R22 full-path keys + three severities + Path fallback, R28 ladder incl. the lsass-vs-protected-pair boundary, R13 machine note + gate, render counts/details/XSS/prose pins); retargets in test_v219/v220/v222/v244/v248; full suite green

## v2.75
- **Post-release review fixes** (final whole-branch review v2.69->v2.74, one fix wave, scoped re-review clean)
  - Scripted CLI focus runs zero-prompt again: the v2.73 From/To window prompts gated only on window-arg absence, so `-Mode Focus -ParsePath <case> -ProcessName x` blocked on two Read-Hosts (v2.72 ran without prompts); the gate now requires the interactive auto-detect flow (Path unbound) - `-ParsePath` CLI never prompts, the menu [9] wizard keeps all three prompts, menu [P] follows CLI parity by design
  - `-SimpleUI -NoMenu` can no longer block on the [O] Open-report ReadKey (the SimpleUI site passed `-Prompt:$true` unconditionally - now guarded like the Parse and standard sites)
  - A re-parse that ranks zero leads now deletes the stale `csv\derived\leads.csv` (previously both the report and the draft silently served the previous case's ranking); report falls back to inline building, draft skips the block
- Tests: test_v270 grown to 226 checks (CLI-zero-prompt behavioral pin, SimpleUI [O] NoMenu pin, zero-lead deletion scenario); full suite green

## v2.74
- **Analyst-first case folder - the results folder reads like a report, not a dump** (executed as one task-batch with per-task review)
  - **Sortment completed** (R5.1): the EZ native tools (`PECmd`/`LECmd`/`JLECmd`/`AmcacheParser`) wrote straight into the csv root, so real cases carried loose files the v2.42 category folders never caught (`amcache_*.csv`, `jumplist_parsed_*.csv`, `lnk_parsed.csv`, `prefetch_parsed*.csv`, `usn_write_bursts.csv`). The sortment map gains wildcard entries (`amcache_*`, `jumplist_parsed*`, `prefetch_parsed*` -> artifacts) with wildcard-aware root resolution in `Get-CaseCsvPath` (exact names still outrank wildcards), and `Invoke-RegenerateOutputs` now sweeps loose csv-root files into their category folder before any reader runs - one log line per move, idempotent, locked-file failures skip with a log. The worker map-literal seeding round-trips the wildcards (real-runspace smoke). The csv root now holds only folders
  - **ANALYST-START-HERE.txt** (R5.2): every regen writes it at the case root - verdict one-liner, `open report.html`, a plain-language folder map (`volatile\ = what was running when we arrived`, ...), and the top-5 files to open (existence-checked, never invented). Rebuilt on every regen
  - **[O] Open report.html** (R5.2): the Parse Done screen and both collect done screens offer `[O]` to open the case's report in the default browser - guarded for a missing report and skipped on unattended `-NoMenu` runs
  - Known cosmetic: the Parse Done line's `Done: X -> Y CSVs` counts csv-root files only, so post-sweep it reads lower (foldered, not lost)
- E2E (real WIN11 case re-Parsed on a temp copy): csv root swept to zero loose files with everything under `csv\artifacts\` et al, ANALYST-START-HERE.txt renders verdict + folder map + top-5, report and verdict byte-stable (SUSPICIOUS rank 2). Tests: test_v270 grown to 220 checks (wildcard reader contract, behavioral sweep + idempotency + locked-file skip, post-move import parity, START-HERE content + re-regen, [O] wiring + guards, worker wildcard round-trip); full suite green

## v2.73
- **Focus in the GUI + live box + time window** (executed as one task-batch with per-task review; the "suspicious of a process on this box" flow)
  - **Case auto-detect + Quick-collect offer** (R4.1): menu [9]/[P] no longer demand a typed case path - the wizard scans the kit root for `OPHIRA_*` folders/zips, uses a single candidate outright (`using case: <name>`), offers a newest-first numbered pick for several, and when NO case exists asks `Run a Quick collection now (~1-2 min), then focus? [Y/n]` - on Y it runs the standard Quick collect (canary-style relaunch, `-NoMenu` never prompts), diffs for the fresh case folder, and resumes straight into the indicator prompt; on `n` it names the CLI alternative. One box, one menu key, one indicator - the whole flow
  - **Time window** (R4.2): `-After`/`-Before` params (or From/To prompts, `yyyy-MM-dd [HH:mm]`, blank = all, one re-prompt then degrade) filter the dossier's evidence rows to the window; undated rows are kept when no window is set and dropped+counted when one is; `focus_terms.json` carries `TimeWindow` + `RowsOutsideWindow`, the focus report and the main-report embed disclose `time window: <from> to <to> - N row(s) outside window suppressed`. The expansion term graph stays unwindowed by design (the chain-building is evidence-independent); with no window the outputs are byte-identical to v2.72
- E2E (scratch kit dirs, stdin-driven wizard runs against a case copy - originals untouched): single-candidate auto-detect + needle-path dossier built; CLI `-After 2026-10-01 -Before 2026-10-31` sets TimeWindow with `RowsOutsideWindow` counted and the report disclosure rendered; empty kit + declined offer exits cleanly naming the CLI hint with zero collection; blank-window run carries empty TimeWindow. Tests: test_v270 grown to 181 checks (0/1/N routing, declined-offer spy, -NoMenu zero-prompt pin, 5-prompt window validation trace, byte-identity without window, CLI parity arms, regen-never-windows pin); one Read-Host stub retarget each in test_focus/test_v216; full suite green

## v2.72
- **Report weight - the analyst reads the story, not the megabytes** (executed task-by-task with per-task reviews; E2E on the real WIN11 case: report 3.3MB -> 493KB with the verdict byte-stable)
  - **Focus embed: interesting-first + cap** (R3.1): the main report embedded EVERY dossier instance with its full per-instance tables (16,754 of 18,517 lines / 4MB on the real case, one 25-row-section cap but no instance cap). Instances carrying injection/tamper/beacon/persistence/file-drop evidence now embed FIRST and always (never counted against the cap - the scary stuff can never be cut); ordinary instances cap at 15 ordered by evidence rows; a `showing X of Y instances` pointer links to `focus\focus_report.html`. Presentation only - `focus_instances_detail.json` keeps every instance byte-identical
  - **Sparkline + evidence window clamped** (R3.2): stray decade-old timestamps (2006-2020 amcache/MFT strays on the real case) spent the sparkline's pixels and stretched the evidence window across 20 years. Both now clamp to `max(30d, min(LogHours, 90d))` with one honest note (`+ N older event(s) before <cutoff>`); busiest-day = busiest inside the window; the no-clamp path is byte-identical. supertimeline.csv and `-Mode Timeline` untouched
  - **Timeline newest-150 self-noise suppression** (R3.3): the inline newest-150 table led with Ophira's own `wevtutil epl` collection exports (the collector runs last before export). Rows matching the case's own `raw\evtx\*.evtx` exports or kit paths are suppressed and backfilled to 150, with the caption disclosing `collector self-noise suppressed: N rows`; a wevtutil row targeting anything else stays; no toggle (the note discloses, `-Mode Timeline` shows everything), supertimeline.csv untouched
- E2E (real WIN11 case re-Parsed on a temp copy, stale focus folder removed): 493KB report (was 3.3MB), path-seeded 6-instance dossier embed, clamped window + note, pre-2025 sparkline bars gone, self-noise note rendered, verdict byte-stable (SUSPICIOUS rank 2, 92%). Tests: test_v270 grown to 142 checks (embed partition/cap/pointer + JSON byte-identity, clamp math incl. LogHours/24 + floors + degenerate all-old case + no-clamp byte-identity, suppression predicate + backfill + honest captions + different-target survivor); v266/v262/v259/v239 embed/sparkline/window pins all green; full suite green

## v2.71
- **Lead precision - one builder, one truth, strongest lead first** (executed task-by-task with per-task reviews)
  - **One lead builder, two consumers** (R2.1): leads were built twice - inside the report render AND separately (hunt-only, file-order) by the case-draft builder, so draft and report disagreed. A new shared `Get-TriageLeads` builds the ranked list once; `Invoke-RegenerateOutputs` calls it before both consumers and persists `csv\derived\leads.csv` (8-column projection, sortment/evidence-index/focus-scan wiring included, never woven into the supertimeline or SIEM export). The report renders the persisted rows (inline fallback for old cases / direct renders); the draft's BEST LEADS is now a projection of the same list
  - **Strength-ordered leads** (R2.2): crit leads rank by corroboration category count (entities_binaries `Categories`), then source priority (HIGH process > YARA > beacon > hunt > IOC > chain), then title - no more file-order leads. Degrades cleanly to source-priority ordering on cases without entity correlation
  - **Auto-focus seeds the full path** (R2.3): the hunt-rule fallback stripped `C:\Windows\Temp\<random>\svchost.exe` to its leaf and focused the OS process NAME - 5000 rows / 400 instances of every legit svchost on the box, burying the one malicious binary. The full path is now the seed (the focus core's own `\Device\HarddiskVolumeN` normalization handles the rest) with a leaf-name re-seed fallback only when the path matched nothing. E2E on the real case: dossier 400 instances -> **6 instances on the actual path**
  - **Lead cards gain an upgrade/downgrade line** (R2.4): each card renders one `Upgrade if: ... - Dismiss if: ...` line from a small static map keyed on the lead class (renamed LOLBin, download-exec, Defender real-time/exclusion tamper, HIGH process score, C2 beacon; IOC-hash and `review:` classes stay silent, unmapped classes render no line). Review caught the tamper key matching R30 hollowing/R25 RDP-tamper leads with an incoherent AV-config dismiss line - key anchored to the Defender real-time family instead
  - Known ordering note: same-source HIGH-process leads now tie-break by title (was score-desc) when corroboration counts tie - deterministic and header-documented
- E2E (real WIN11 case re-Parsed on a temp copy, stale focus folder removed): needle LOLBin is lead #1 (was #2 behind the benign 7z download), 7z appears once, draft leads == report leads (one truth), upgrade/dismiss lines render, auto-focus builds the path-scoped dossier (6 instances, was 400), verdict byte-stable (SUSPICIOUS rank 2, 92%). Tests: test_v270 grown to 96 checks (extraction/ranking/persistence/fallback/wiring + auto-focus behavioral runs with real Invoke-FocusCore + upgrade-line map coverage incl. the hollowing-negative); test_v231/test_v266/test_focus harness retargets (extraction lists only); full suite green

## v2.70
- **Verdict story honesty - the report says exactly what fired** (executed task-by-task with per-task reviews; all findings root-caused against the real WIN11 case)
  - **Hunt signal names what fired** (R1.1): the verdict signal was named with a 20-technique laundry list (`Hunt technique - renamed binary / side-load / download-exec / LSASS access / ...`) while only some rules fired - now `Hunt techniques (N fired)` with N = distinct fired rules, and the detail lists each distinct rule with its occurrence count (`Cross-process injection (remote thread) x2; Downloaded then executed x2; ...`, cap 3 + `+N more`), deduped (the real case showed `Downloaded then executed` twice). Weight (2) and the verdict.json Count contract (total events) unchanged
  - **Weight-0 signals leave the contributing list** (R1.2): storm-gated `Sigma detection - high` (single-rule storm, weight 0) rendered between real weight-2 evidence reading as if it contributed - w0 signals now render under a separate grey `Noted (no verdict weight - context, not evidence of compromise)` group after the contributing list, evidence links intact; contributing list = weight >= 1 only; no Noted group when nothing is weight-0. verdict.json + draft unchanged
  - **Defender stale-history detail fixed** (R1.3): the real case rendered ` @ 10/11/2026 5:45:17 PM` fragments - empty threat names before a locale-stamped date. Root-caused two layers: the EID-1116 parse now captures the real message dialect (`Name: <threat> ID: <n>`, verified against all 6 real rows) so ThreatName is no longer empty on new collections, and the detail renderer drops nameless rows entirely (never a bare ` @ date`) while normalizing stamps to the `yyyy-MM-dd HH:mm` generated-stamp dialect (raw-string fallback); the `+N more` suffix counts named rows only (an all-nameless signal renders empty, not a headless `; +3 more`). Fresh/stale classification and all v2.60/v2.64 gates untouched
  - **Entity-level lead dedupe + draft stamp dialect** (R1.4): one file flagged by two hunt rules yielded TWO leads (the real case showed the 7z download twice in the draft) - hunt leads now dedupe per entity (case-insensitive) in BOTH the report lead cards and the draft BEST LEADS, joining distinct rules with ` + ` and deduping ATT&CK tags; `Get-CaseNarrative` normalizes embedded Ophira-generated stamps to `yyyy-MM-dd HH:mm` (the draft's `10/12/2026 7:43:01 AM` locale shapes are gone; unparseable text stays verbatim)
  - **Flaky gate fixed**: test_v227's `8.4: merge logged` failed once in a full-suite run (passed standalone) - the amcache split-CSV merge's three file ops (header probe, Import-Csv, Export-Csv) were single-try inside one catch, so a transient real-time-AV lock silently killed the merge (the v2.52 "raced AV quarantine" class); each op now retries 3x/250ms with `-ErrorAction Stop` and the honest failure catch remains the final fallback - a persistent lock now logs a failure instead of a false success
- E2E (real WIN11 case re-Parsed on a temp copy): verdict rank byte-stable (SUSPICIOUS rank 2, 92%, 5 signals), hunt signal reads `Hunt techniques (5 fired) x7` with deduped counted detail, Defender stale detail renders empty (nameless rows) instead of ` @ date` fragments, draft has one 7z lead and zero AM/PM stamps, w0 storm signal renders under `Noted`. Tests: new test_v270 (43 checks - hunt naming/dedupe/cap + zero-findings, w0 group separation + no-w0 negative, real-shape 1116 parse + nameless-render pins + stamp dialect, entity dedupe report+draft + non-over-dedupe + verbatim-stamp guard, headless-tail pin); hunt name pins in test_v233/v236/v248/v250 retargeted (regex-coverage checks untouched); test_v227 standalone + full suite green

## v2.69
- **RUN detail + a real help section (the two feature asks from the R&D session)**
  - **F1 - full RUN detail on both screens, always on**: every finished module now prints one console line with its id + name, what it saved (relative csv path + REAL row count) and elapsed seconds - `  [2.3] Scheduled tasks .......... csv\persistence\scheduled_tasks.csv 214 rows 1.8s`. Data comes from `Save-Rows` recording each artifact save (success/empty/FAILED as `-1`, never a fake 0) into a per-module list; pooled workers carry the same list home in an extended result-record field so phase B/C lines show real numbers too. The SimpleUI front-screen keeps its friendly step headers with the detail lines beneath; the standard menu run keeps the pre-run `[x/y]` progress line as instant feedback and adds the detail after completion. These lines ARE the run feedback (they print at Normal and Verbose on both screens), but `-LogLevel Quiet` still silences them; the case-log contract is untouched
  - **F2 - a real help section**: comment-based help on the param block (.SYNOPSIS, .DESCRIPTION, all 35 .PARAMETERs with what + when, 14 .EXAMPLES covering menu/unattended/SimpleUI/log-window/share+delta/fleet/Setup/Parse/Focus/Timeline/ExitVerdict/Tune/Help flows) rendered via `Get-Help` - one source of truth. Reachable three ways: `Get-Help .\Ophira.ps1 -Full`, the new **`-Mode Help`** (prints and exits 0 right after the PS-version gate - no config, no elevation, no side effects), and a menu **`[H] Help`** entry that renders and returns to the menu
  - Pool detail lines render in version order (`[version]` sort - `4.10` after `4.9`, not after `4.1`); the run-detail helper hardens its row-count reads through the v2.67 safe-cast helpers
- E2E: `-Mode Help` renders 573 lines (all sections, 14 examples) with exit 0 and zero side effects; real-case `-Mode Parse` byte-stable (verdict SUSPICIOUS rank 2, coverage/report assertions all pass). Help text audited against the code line-by-line (17-point accuracy check: preset semantics, log-window precedence, ExitVerdict exit math, PushTools/DeltaPath/fleet flags). Tests: new test_v269 (52 checks - detail-line format/degradation/gating behavioral, Save-Rows recording incl. the FAILED sentinel, a REAL runspace worker smoke proving the Saved field round-trips, wiring pins for both dispatchers + SimpleUI + Quiet gate, help-block completeness, a live `-Mode Help` behavioral run, menu + ValidateSet pins); test_v267 report-region window shifted by the exact upstream line delta; full suite green

## v2.68
- **Robustness + honesty in the numbers (B7/B8/casts) and the cosmetic batch (B11-B16)** (executed task-by-task with per-task reviews; Task 1 regex stress-tested against real 5007 evidence, Task 2 audited line-by-line after a mid-task editor corruption was fully recovered and verified clean)
  - **`CoveragePercentUnadjusted` is finally unadjusted** (B7): v2.64 shipped it as a copy of the already-corrected value - it now carries the coverage fraction BEFORE the -15-weight non-elevated correction (same rounding/clamps), so non-elevated cases show the honest gap (`Unadjusted 8 vs Confidence 0` shape); elevated cases are identical by design and unchanged
  - **EcsConfigs exclusion regex reads whole paths** (B8): the `Windows Defender\[\w\\]+` capture stopped at the first space/dot/colon, truncating real 5007 evidence paths mid-value - the new span crosses spaces (but not ` = `/`New value:`/`Old value:` separators, matched against real defender_config_events rows), so EcsConfigs-only findings drop and real exclusions keep with the path intact
  - **Producer-side casts guarded** (v2.67 B5 follow-up): the entity correlation builder's `[double]"$($r.KB)"` and `[int]"$($r.FailedLogons)"` route through `ConvertTo-SafeDbl`/`ConvertTo-SafeInt` - a garbage console-history KB or brute-force cell no longer aborts entity building
  - **Cosmetic truths** (B11-B16): confidence bar and label derive from one rounded value (bar said 95 while text said 95.6); ATT&CK techniques group under EVERY tagged tactic (a `discovery, credential-access` rule no longer hides its second half) with the full tactic list in the cell; equals-cap captions say "All N" instead of implying more rows exist ("First 30 of 30"); the sigma drill-down's EID datalist is built from the rule's FULL row set, not just the embedded budget rows; 39 redundant `^(?i)` inline flags swept from `-match`/`-notmatch` literals (the one survivor is a byte-pinned wizard sentinel; `switch -regex` and `[regex]::` sites correctly keep theirs); the menu gains `[P] Process dossier` so `-Mode Process` is reachable without reading the README - the bare-launch arm prompts mandatory-non-empty and honors a preset `-ProcessName`
  - **Dead code + stale comments**: the `$emptyWhy` wildcard fallback that could never match (no starred keys exist - the starred ones live in the `$desc` map whose lookup is alive) is gone; the two "+/-15 min" comments now say +/-30 like the code; the R&D-listed "trailing comma in Write-Host" was investigated and is prose inside a string (regression-guarded in tests instead of a phantom fix)
- E2E (real WIN11 case re-Parsed): verdict byte-stable (SUSPICIOUS rank 2, 92%, 5 signals), elevated Unadjusted == Confidence (92), no equals-cap captions, datalists render, report complete. Tests: new test_v268 (58 checks - B7 three-relation pins incl. the non-elevated 8-vs-0 shape, B8 regex decision table against real evidence strings, cast/compat source pins, caption logic, datalist full-set pin via a budget-tail-only EID, menu wiring); test_v264 A7d retargeted from the old lie to the honest 8; test_v218 harness list gained the safe-cast helpers; test_v266 datalist pin retargeted; test_report_security caption pin retargeted; full suite green

## v2.67
- **Report correctness pack - the report stops lying in small ways** (executed task-by-task with per-task reviews; every fix fixture-tested and E2E-verified by re-Parsing the real WIN11 case)
  - **VT links only where they mean something** (B1): `New-VtLink` treated any dotted string as a searchable indicator, so process filenames (`OneDriveStandaloneUpdater.exe`, `node.exe`, ...) rendered as VirusTotal search links - analyst noise, not a lookup. Hashes, IPv4 addresses and real domains still link; paths (any separator/whitespace) and executable/document filenames degrade to plain text (`.com`/`.zip` deliberately stay domain-class - they are real TLDs)
  - **Every "appears in" chip is a working link** (B2 + B4): entity-card and lead-card chips resolved through an artifact-name lookup while entity evidence carries category tokens - on the real case 40 of 42 chips rendered grey/dead with only `sigma`/`yara` live. The anchor mapper now knows the category vocabulary (`running`/`hash`/`verdict` -> Processes, `conn` -> Network, `svc`/`task`/`autorun-persist` -> Persistence, `srum-usage` -> the SRUM table inside Connections, `4688-exec`/`share-staging`/`web-anomaly` -> the timeline weave, `mft-created` -> File system, `loldriver` -> Drivers, `memory_live_scan` -> Hunt - every target verified against the section that actually renders that evidence; `memory_netscan` stays honestly unmapped, it renders nowhere)
  - **Elevation tri-state** (B3): legacy (pre-v2.55) cases record `AdminElevated: null`; the `[bool]` collapse turned unknown into NOT-elevated, wrongly applying the -15 non-admin coverage penalty and a false "Run was NOT elevated" caveat while the report banner correctly said `Elevated: unknown`. Unknown now stays unknown (the verdict's coverage math falls back to the analyst-side probe as designed). The R&D-session "verdict.json Floor is empty" oddity was a reader-side wrong property name - signals serialize their floor as `Weight`; regression-pinned via a real ConvertTo-Json round-trip
  - **One bad cell can't abort the report** (B5): report-side `[int]`/`[double]` casts on CSV cells (whitespace, garbage text and overflow throw in PS 5.1) now route through `ConvertTo-SafeInt`/`ConvertTo-SafeDbl` defaults - the triage-leads block in particular used to vanish silently on a single bad sort cell
  - **Every empty artifact explains itself** (R1): the evidence index grew 75 why-empty entries covering every zero-row-able artifact (per-EID Sysmon config/coverage causes, Defender service states, DC-only Kerberos telemetry, "empty is good" rows for IOC/USB/ADS/webshell sweeps, Prefetch/UAL disabled-on-server notes), plus a partial-Sysmon-coverage note when some Sysmon classes have rows and others sit at zero ("read the empty Sysmon classes as blind spots to widen, not as proof nothing happened"); `remote_access` and `browser_files` lost their blank "What it is" cells
  - **Small truths**: "NEW since previous collection" no longer renders empty parens on re-parsed cases and the baseline/delta state resets per case (B9, `$script:DeltaCount` rides along); beacon why-texts state the real combined network+DNS 15-event gate
- E2E (real WIN11 case re-Parsed): 13 VT links remain - 0 on filenames (was 17 links incl. 4+ filenames); 0 dead chips (was 40) with 46 live linked chips; 0 blank evidence-index descriptions; 0 zero-row artifacts without a why; verdict A/B-verified byte-stable against v2.66 HEAD on identical inputs (SUSPICIOUS rank 2, same 5 signals both sides). Tests: new test_v267 (243 checks - VT-link table, anchor-map token table + memory overrides, tri-state Open-CaseSession drives, safe-cast behavioral + site sweeps, why-map coverage sweep, Weight serialization round-trip); test_v266 pins retargeted for B2 chip linking with lead-card chip-link pins added; test_v256 CatCount-sort needle retargeted; full suite green

## v2.66
- **Report nav + linking + search - the analyst-UX slice** (executed task-by-task with per-task reviews; every fix tested against rendered output and E2E-verified on a copy of the real case)
  - **Nav tells the truth**: the jump nav now matches the rendered section order (it promised Timeline-before-Snapshot, Drivers/Hunt/Entities ordering that contradicted the body, and Leads-before-Verdict) - one aligned order, no dead promises
  - **Case-file links are portable**: `file:///E:/...` absolute analyst-disk hrefs are gone - every case-file link (evidence index, "Also in the case", Focus dossier, drill-down pointers, the new ATT&CK/gaps links) is a **relative** `csv/...`/`raw/...` href that survives zipping, emailing the folder, or moving the case; a missing file still degrades to plain text exactly as before
  - **Dead anchors wired**: the Security-posture-gaps and Credential-material-exposure verdict signals linked to nothing - both now jump to the snapshot section like their siblings; the sigma drill-down's "full CSV" pointer is a real case-file link too
  - **Signals deep-link into evidence**: ATT&CK technique expansions carry the rule's RecordID/EID straight into the same-rule drill-down (pre-filled filter, opens the table); triage lead cards pre-fill the target section's filter with the entity instead of dumping the analyst at the section top; unmapped entity chips render grey (honest "informational, no section") with deterministic chip order; the focus activity-graph legend repeats as a compact sticky mini-key above the per-instance list
  - **Tables that tell the truth about their size**: the sigma drill-down now says `showing N of M embedded` (it counted the embedded share as if it were the rule's total - a 4,000-hit rule read as "24 hits"); budget-starved rules hide their dead filter/pager UI instead of showing controls over an empty table; an EID datalist and page-size jump make the embedded rows navigable; the timeline table regains source + from/to date filters (composing with the text box - inline table only, full pivoting stays `-Mode Timeline`); Processes, ATT&CK tactics and Entities sections get one shared filter box each
  - **One timestamp dialect + honest empties**: Ophira-generated report stamps render `yyyy-MM-dd HH:mm UTC` (raw evidence cells stay verbatim - the lexical date filter depends on them); blank `Case: | Analyst:` slots degrade to `unknown`/`not recorded` like the elevation fallback; an empty Processes section explains itself; the brute-force table's unnamed column is labeled `VT`; gap rows with empty cells link `raw\analysis\evtx_gaps.txt` directly
- E2E: real-case copy through `-Mode Parse` - 0 `file://` refs, all nav anchors live in document order, 126 relative hrefs resolve from the moved folder, `showing 102 of 449 embedded` on a real starved rule, 5 budget-exhausted rules render summary+CSV only, deep links carry real RecordIDs with zero orphan targets. Tests: new test_v266 (77 checks - nav/H2 alignment, anchor existence, relative-href + no-drive-letter pins, deep-link RecordID carries + orphan sweep, filter composition, stamp dialect with the raw-evidence verbatim guard, fallbacks and empty-states); test_v256 file-link assertions retargeted to the relative scheme; full suite green

## v2.65
- **Worker seeding + IO correctness - closing the v2.58 bug class** (executed task-by-task with per-task reviews; every fix behaviorally tested through the real worker mechanism)
  - **Preamble seed completeness**: pooled workers now receive `$script:Verbosity`, `$Sysmon`, `$IsAdmin`, `$script:EndpointAdmin`, `$script:HostRole` and a `$script:FlashLines` list - previously any pooled module branching on these read `$null` and silently took the wrong path (Sysmon-conditional parses, elevation gates, role packs); `Test-IsAdmin`/`Out-Flash`/`Get-DotNetRelease` join the SharedFunctions whitelist (an `Out-Flash` call in a worker was CommandNotFound). Seeds follow the existing quote-doubling literalization (proven with an `O'Brien-DC` round-trip) and the worker `Write-CaseLog` override stays file-only
  - **Error-path symmetry**: the inline dispatcher now mirrors the pooled dispatcher's catch-log-continue behavior - a module whose Run block throws no longer crashes inline runs while only logging in pooled runs. Investigation also found a worse latent shape: a failed preamble `Invoke-Expression` was a **silent false-success** (the parse error sat uninspected in the error stream and the run proceeded unseeded) - the preamble is now wrapped in both paths and failure is loud
  - **FAILED artifacts can't masquerade as data**: `Save-Rows` failures write `FAILED: msg` files, which `Import-CaseCsv` parsed as a garbage header row - the reader now returns `@()` with an honest warning, and the evidence index explains the failure instead of showing a naked 0 (or worse, the yara "matched nothing" clean line)
  - **Literal-path reads**: `Import-CaseCsv` reads via `-LiteralPath` inside its try (locked file -> `@()`, paths with `[`/`]` work); the intentional `Test-CaseCsv` wildcard asymmetry is documented at both sites so nobody "fixes" it into a bug
  - **Singleton batches exercise the pool**: advanced-mode phase batches route through the pooled dispatcher at ANY size - the `Count==1` inline shortcut that masked worker-only failures (the exact reason v2.58 hid for 16 releases) is gone; SimpleUI front-screen runs and the volatile phase A stay inline by design; both dispatchers now filter worker output to real result records so a leaking module can't shadow results
- Tests: test_v258 grows 22 -> **77 checks** - per-variable worker smokes (real runspaces, polarity negative-asserts, the file-only logging guard), a mutation-proven RunText-failure pin (the test was shown to fail when the try/catch is broken), inline/parallel parity markers, FAILED/LiteralPath/locked-file behaviors, pool-routing proofs with the SimpleUI and phase-A paths pinned; full suite green

## v2.64
- **Verdict honesty v2 - the live case that read LIKELY COMPROMISED on weak evidence now reads SUSPICIOUS** (executed task-by-task with per-task reviews; every fix E2E-verified on a copy of the real case)
  - **Escalation gate**: two distinct weight-2 signals no longer escalate to LIKELY - it now takes **three** suspicious-grade signals when nothing weight-3+ exists (the live case escalated on five weak weight-2s with zero YARA/IOC/beacon/Sigma-crit corroboration)
  - **Stored WiFi demoted**: a captured home-WiFi key is hygiene, not compromise evidence - module 8.15 grades it LOW (report table + `raw\wifi` evidence preserved) and the Credential-material-exposure signal now keys on HIGH rows only (auto-logon password, LSASS dump on disk)
  - **PS-profile skeletons**: a <=200-byte profile with no suspicious keywords no longer carries the `user-path` verdict flag, and the same profile basename across `WindowsPowerShell\`/`PowerShell\` writes ONE row instead of counting twice (anything with IEX/DownloadString/encoded-command/etc. keeps full weight; unreadable or >200-byte profiles stay conservative)
  - **Defender remnant honesty**: a `live-catalog` row with no detection date, inactive threat and empty Resources reads as stale (weight 1, report-only) instead of riding the v2.60 schema-less fresh-default forever; genuinely schema-less pre-v2.55 cases keep the old default
  - **Hunt/posture contradiction closed**: a 5007 exclusion finding mentioning ONLY `EcsConfigs` no longer feeds the hunt-technique verdict signal when the posture audit says no exclusions exist (all findings stay in the report; real exclusion evidence still counts when posture shows WARN)
  - **Lone HIGH process corroboration**: a single HIGH-scored process below score 8 needs corroboration (YARA/IOC/beacon/Sigma-crit-high/hunt) to carry verdict weight - a score-6 unsigned binary with a clean YARA run demotes to weight 1 with a visible note; the corroboration check uses the storm-gated Sigma count so 6 events from one noisy rule cannot self-corroborate
  - **Coverage is a fraction, not a capped sum**: the banner/draft/console now show `86% (21/29 sources)` instead of a capped 100% on a case missing 8 sources (denominator = total possible weight; the v2.55 "not a probability" wording stays verbatim; verdict ranks unaffected)
  - **Clean-check alignment**: the "Checked and clean" rows now suppress on exactly what the verdict counts (credential `^high$`, log-tamper EventId 1102/104 with Meaning fallback - the old Detail read could never match), and the beacon-clean row no longer claims sensor health when neither Sysmon nor DNS telemetry was collected
- **Worker window hardening + permanent sweep guard**: the hayabusa block's bare `$LogHours` read (the one site the v2.60 MFT fix missed) is now explicitly `$script:LogHours` - investigation proved pooled workers were NOT silently scanning full range (dynamic scoping resolves the bare read to the seeded value; probe-verified twice), so this is clarity hardening for the day module-ization severs the scope chain, shipped with a new regression guard that sweeps all 49 module Run blocks for bare `$LogHours` reads
- E2E: the real compromised case re-Parsed flips **LIKELY COMPROMISED -> SUSPICIOUS (exit 2)** with the credential/hunt/Defender/lone-HIGH signals gone or demoted and an honest `86% (21/29 sources)` coverage line; rank stays correct on all fixture shapes (2x weight-2 stays rank 2, 3x escalates, weight-3 carries alone). Tests: new test_v264 (58 checks - escalation gate invariants incl. the 5x-weight-2 live-case shape, every signal-quality fix, coverage math against the real 29-entry/166-weight table, clean-check predicates, worker window smoke + sweep guard); test_phase_f escalation retarget, test_v214 label fix, test_v261 beacon-gate retargets; full suite green

## v2.63
- **Hardening pack - report security, correctness, perf and console noise (six fixes, all E2E-verified, executed task-by-task with per-task reviews)**
  - **XSS closed at every sink**: all Level values the report renders (drill-down filter options, Sigma table cells, ATT&CK technique rows, drill-down summary spans) and the fleet-report cells now go through `ConvertTo-HtmlEsc`; the `var RULES` drill-down JSON embed hardens `<` -> `\u003c`; `$Computer` is escaped in the title/meta. The banner elevation reads ONLY the case's own case.json - a missing `AdminElevated` renders `Elevated: unknown` and render time never live-probes again (the v2.55 analyst-box-elevation bug class closed in both banner and recommendation logic). E2E repro: a poisoned hayabusa Details/Level row planted in a copy of the real case - raw injection present pre-fix, absent post-fix, drill-down data intact. Bonus: the `$lvlOpts` rewrite also fixed a latent defect where the level dedupe was a no-op (the whole pipeline was interpolated into one giant `<option>`)
  - **Correctness**: the ps_decoded_commands caption tells the truth - "First 30 of 35" when more rows exist; printing no longer hides collapsed `<details>` (removed from the print-CSS hide list) - beforeprint opens the closed ones remembering which, afterprint re-closes exactly those (user-opened state never clobbered, canceled prints restore)
  - **Perf**: `New-HtmlReport` imports the supertimeline ONCE at function top and derives all three view sites (glance/entity/master-timeline) from the hoisted array (consumer audit: pipe/sort only); `Get-CleanCheckSummary` gains optional `-HayRows` so the report passes the already-imported rows; the evidence index counts rows via an inline streaming `[System.IO.File]::ReadLines` counter (exact empty/`# no entries`/header-only/N semantics, locked files still land 0 via the kept catch) instead of loading every case CSV fully into memory. Real-case E2E: Parse 78.3s -> 73.9s, master-timeline section byte-identical
  - **Console noise**: new `-LogLevel Quiet|Normal|Verbose` param (default Normal) -> `$script:Verbosity` gates ONLY the console - the log file keeps the full record at every level. Quiet silences case-log lines, Out-Flash and native-tool tails (Verbose shows them, `-QuietLog` file-logging unchanged); four blank-line writes and Clear-Host guard SimpleUI/verbosity. E2E: Quiet Parse console 4002 bytes total while collection.log grew 473 -> 874 lines
  - **Unattended runs**: `-NoMenu` no longer hangs on module 7.1's memory-capture prompts - both Read-Host calls (winpmem URL, RAM-capture confirm) early-return "Memory capture skipped (non-interactive -NoMenu)"; guard keys on NoMenu only (SimpleUI owners keep their prompts)
- Tests: new test_report_security.ps1 (poisoned payloads absent from the WHOLE rendered document, elevation fallback with a `Test-IsAdmin { $true }` stub that would flip the banner on any live-probe regression, caption/print-listener statics, fleet-sink render), new test_loglevel.ps1 (36 checks - verbosity gates per level, log-file-always-full invariant, real `cmd /c` process tail behavior at each level, NoMenu guard branches), test_evidence_index.ps1 gains the four row-count fixtures (regression pins for 0/0/0/N); full suite green. Known ceiling: `-LogLevel Quiet` still prints the static launch banner + Parse progress (~4 KB) - the full ~42-site sweep is deferred to v2.64

## v2.62
- **Detection surface expansion - eight new ASEP categories, ADS-on-PE scan, webshell content scan** (all read-only, all flag-first per the FP doctrine: new categories render report-visible and only genuinely anomalous values - `user-path`/`nondefault` - join the existing 'Uncommon persistence mechanism' verdict signal)
  - **ASEP module 2.6 additions**: Active Setup `StubPath` (per-user logon stager spot), per-user screensaver `SCRNSAVE.EXE`, Office startup add-ins/templates (WLL/XLL/dotm/xlam in the dirs Word/Excel autorun - `user-path` weight, these dirs execute whatever lands in them), Outlook client-side rules (existence-only, observational), Chromium browser extensions (Chrome+Edge with manifest names, `new-in-window` flag when the version dir appeared inside the log window - report-only), PowerShell profiles (user Documents profiles = `user-path`; AllUsers system profiles judged by path), print processors + monitors (driver DLLs), W32Time time providers. Users enumerated via the shared ProfileList parser + `C:\Users` walk
  - **ADS scan (module 5.5)**: executables kept by the MFT recency pass that still exist on disk get stream-scanned (`Find-AdsOnPe`, capped 120) - a non-`Zone.Identifier` ADS on a PE is the classic payload-stash/stager spot -> `csv\ads_findings.csv` + hunt rule **R34** (medium, T1564.004) + a "Checked and clean" row when empty
  - **Webshell content scan (module 8.12, opt-in WebServer/Full)**: newest 300 aspx/jsp/php/ashx/asmx under inetpub + `applicationHost.config` physicalPaths (2 MB cap) run through `Test-WebshellContent` heuristics (eval(Request, execute(Request, cmd /c, long base64 blobs, process start) -> `csv\webshell_candidates.csv` + hunt rule **R35** (medium, T1505.003, "verify against the source-control baseline" - heuristics, NOT signatures)
- E2E on a fresh live collection: 28 ASEP entries with 5 new categories firing (ActiveSetup 11, BrowserExt 2, PsProfile 2 - the box's real user-path PS profiles correctly flagged, PrintProcessor 1, TimeProvider 3), ADS scan ran clean in the pooled worker path, zero false R34/R35 findings on a clean box, evidence-index + clean-check rows render. Tests: new test_v262 (26 checks - real NTFS ADS behavioral incl. Zone.Identifier exclusion and gone-file skip, webshell heuristics vs benign content, verdict-gate report-only semantics, wiring statics); test_asep/test_ntfs_module/test_phase_f/test_v215 fixture extracts gained the new shared helpers; full suite green

## v2.61
- **"Assessment at a glance" - the report banner now answers "is it infected?" in both directions**. A clean verdict was only ever argued by absence: nothing on the page showed WHICH checks produced the "no evidence" conclusion. The verdict banner (retitled, same #verdict anchor) gains three elements around the existing signals: a plain-language **meaning line** per rank (what the level does and does NOT mean - rank 1 explicitly says "this is not a guarantee"), a **Checked and clean** list - every engine that ran and found nothing renders as a green row with the examined count where the data carries one (Sigma N events/0 crit-high, YARA N binaries/0 matched, IOC feed N indicators cross-referenced across 7 surfaces/0 matches, beacon detection, technique hunt, USN mass-modification, LOLDrivers, brute-force N logons/0 candidates, log integrity, credential sweep, svchost masquerade, WMI subscriptions; checks WITH findings are omitted - they already render as signals; checks whose source data is absent are omitted - the coverage table explains those), and an **Evidence window** line (first-to-last master-timeline timestamp + busiest day). The caveats list is retitled "Could not check / what would change this verdict" - same list, honest label. New `Get-CleanCheckSummary` is report-side only (reads existing CSVs, no new collection, works on old cases via -Mode Parse). E2E on the real compromised case: 9 honest clean rows render next to the LIKELY COMPROMISED signals - negative evidence and positive evidence on one screen. Implementation note: the first cut had exactly one unparenthesized `Test-CaseCsv 'x' -and ...` condition, which PowerShell's command-mode parsing silently mangled into always-true (the classic `-and`-is-an-argument trap) - the real-case E2E caught the phantom "hunt: 0 detections" clean row on a case WITH hunt findings, fixed and regression-tested
- Tests: new test_v261 (19 checks - clean-summary behavioral incl. finding-omission and no-data-omission, banner wiring statics); full suite green

## v2.60
- **The credential-exposure verdict signal had silently never fired on any case** (found in external R&D, re-verified before fixing): `Get-CompromiseVerdict` filtered `credential_sweep` on a `Severity` column that module 8.15 never writes (it writes `Item/Detail/Risk`) and rendered a `Description` property that also never existed - a host with a plaintext auto-logon password or an LSASS dump on disk got ZERO verdict weight from this floor-2 signal. Filter now keys on `Risk`, detail renders `Item: Detail`; behavioral test feeds a HIGH row and asserts the signal fires with real detail
- **Defender detection weight honesty (FP fix)**: the single 'Defender detection history' signal gave weight 2 to ANY detection count - including the months-old resolved 1116 history that v2.55 just started collecting - and two weight-2 signals escalate to LIKELY COMPROMISED, so stale AV noise + one medium signal could declare compromise. Split: active/`live-catalog` rows and `evtx-history` rows inside the log window keep weight 2; explicitly-tagged evtx-history outside the window demotes to weight 1, report-visible but unable to ride the escalation. Schema-less rows (pre-v2.55 cases) default fresh - legacy behavior preserved. Test proves the exact FP scenario: a lone 2020 resolved detection now lands rank 1, not LIKELY COMPROMISED
- **parse_needed stops lying three ways**: (1) an input dir collected but EMPTY (recycle bin empty at collection - observed live) now says "nothing to parse" instead of advising a `-Mode Parse` run that can never finish it - the generic empty-input branch covers every copy+parse artifact; (2) the shimcache row is skipped while `execution_timeline.csv` covers the data (verified: shimcache.csv has zero analysis consumers - the row demanded a Setup download for data the report already had); (3) missing-input wording reads the case's own `Preset` from case.json - Quick says "module skipped, rerun deeper", Standard/Full say "not present on this endpoint", with an artifact-specific note for RecentFileCache ("often absent on current Win11 builds")
- **Two ceilings retired**: module 5.5's MFT scan was hard-fixed at 30 days ($LogHours was believed unseeded in workers - the v2.58 preamble already seeds it); the cutoff now follows the case's log window via `max(30, LogHours/24)` days, so long-window collections extend coverage and the default never shrinks. `local_admins` now resolves the Administrators group by its language-neutral SID (S-1-5-32-544) via CIM `Get-LocalGroupMember` first - both net.exe output AND the group name are localized on non-English Windows, which is why that parse returned zero members there - with the net.exe parser kept as tested fallback
- Latent robustness: module 7.1's winpmem-download path used top-level-only `$BaseDir` (would die in a worker runspace) -> `Get-KitRoot`; dead `172.31` re-check removed from `Test-IsPublicIp`
- E2E: re-Parse of the fresh live case - parse_needed shrank from 4 circular rows to 3 honest ones (recyclebin empty, RecentFileCache Win11 note, plaso pointer; shimcache gone). Tests: new test_v260 (17 checks: both verdict signals behavioral incl. the stale-only FP scenario, all four parse_needed branches incl. Quick-vs-Standard, cutoff math, statics); test_v241/test_v215 fixtures retargeted to the corrected signal name and non-empty inputs; full suite green

## v2.59
- **SRUM wakes up - the 30-day per-app network history was never collected in ANY case**: module 5.3 (the locked `SRUDB.dat` VSS copy) was opt-in and had never been selected - all 6 real cases had zero SRUM data, which made module 5.4's chainsaw SRUM sub-step dead code in practice and left `srum_usage.csv`, the report's "Top network consumers (SRUM)" section and the entity Bytes line permanently empty. Module 5.3 is now **default-on** (one VSS-backed file copy, ~45 MB, Quick preset stays without it). SRUM parsing moved analyst-side: SrumECmd (Eric Zimmerman, .NET 9 - same lifecycle as SQLECmd: collect raw on the endpoint, parse in `-Mode Parse`, never shipped) joins the Setup catalog, and Parse mode runs it against the case's `raw\sru\SRUDB.dat` + saved SOFTWARE hive, normalizing the NetworkUsages table into `csv\artifacts\srum_usage.csv` (`Application` matches the entity binFromRow list and the report's top-consumer column patterns, so both consumers work without schema branches). chainsaw's shallower endpoint SRUM pass is removed - one deep parser beats two schemas for one artifact. SrumECmd's NetworkConnections table is deliberately NOT imported: on the real schema every row carries an opaque AppId with no ExeInfo (3,157 rows, zero attribution - exactly the un-explainable noise v2.58 fought); the usage table already proves connectivity WITH app identity. parse_needed gains the `srum_usage.csv` row so endpoint collections say exactly how to finish. `New-SuperTimeline` weaves real-traffic rows as `app network usage (SRUM)` (zero-traffic rows skipped so the cap is spent on events), entities gain the srum-usage Bytes evidence
- **Timeline sparkline**: the master-timeline section renders a pure inline-SVG **per-day activity bar chart** above the newest-150 table - the case's shape at a glance (spikes, dormancy, coverage windows) before scrolling, busiest day highlighted in gold, hover tooltips with per-day counts, last 120 active days, no JavaScript
- E2E on a fresh live collection (release build): `raw\sru\SRUDB.dat` saved by the default module in the pooled path, parse_needed guided the analyst, Parse merged 12,335 usage rows (1,993 real-traffic rows woven after cap/dedupe), report renders the sparkline + SRUM section + 34 entity references, temp outputs cleaned. Tests: new test_v259 (19 checks - normalization against the real SrumECmd header shape, weave with zero-traffic skip, wiring statics); full suite green

## v2.58
- **CRITICAL: advanced-mode collections have been dead since v2.42 - every pooled module failed with "Cannot index into a null array"**: `New-WorkerPreamble` seeds worker runspaces with the shared FUNCTIONS, but the CSV sortment map (`$script:CsvCatMap`) is DATA - never seeded. Every worker's first `Save-Rows` call went `Get-CaseCsvPath` -> `$script:CsvCatMap[...]` on a null and died; an entire advanced-mode collection produced only the volatile-phase artifacts. Undetected for 16 releases because (1) the SimpleUI front-screen path runs modules INLINE in-process where the map exists, (2) every test stubs `Save-Rows`, and (3) no release since v2.53 had run a real pooled collection. Found by the zero-result artifact audit demanding a fresh live collection E2E. Fixed both ends: the preamble now seeds the full map literal, and `Get-CaseCsvPath` null-guards (missing map degrades to flat CSV paths instead of dying). New worker-path smoke test runs a REAL module through the real `ModuleWorkerText` + preamble + Save-Rows and asserts the row lands under the mapped category folder - this test failed before the fix and is the regression net for the whole class
- **local_admins.csv was ALWAYS empty**: the parser used `net localgroup administrators | Select-Object -Skip 6`, but real output has only 4 non-blank header lines (Alias/Comment/Members/dashes) - the skip landed on the member lines themselves and discarded them (live-confirmed: this box has Administrator + jsmith, the parser returned 0; rogue-admin hunting had never worked). Parsing moved into a shared `Get-LocalAdminMembers` helper (state-machine: collect between the `Members` header and `command completed`) with tests against the real output shape; locale ceiling documented (non-English net.exe output still parses empty - status quo)
- **v2.53 shellbag orphan cleanup**: cases collected before the v2.54 module fix carry SBECmd per-hive strays at csv root (`jsmith_NTUSER.csv`, `0_jsmith_jsmith_UsrClass.csv`... - the nameless 0-row unknowns the evidence index showed). The regen now removes them (pattern matches all 6 observed shapes, never `shellbags.csv`), logging each removal
- **parse_needed stops sending the analyst in circles**: rows that said "run on analyst PC: -Mode Parse" now probe whether the parser tool exists in the kit at all - when it does not (shimcache/AppCompatParser observed on the real case), the advice becomes "parser tool missing from the kit - run -Mode Setup first" instead of a Parse loop that changes nothing
- **Empty artifacts explain themselves**: the evidence index gains a why-empty map - 25 known-condition artifacts (4688 auditing disabled, no Sysmon, opt-in skipped, recycle bin empty, no beacons, WMI persistence absent = good...) render a "why empty" line under the description instead of a naked 0. The RDP descriptions document that the channel's 1114 EID-59 rows on the dev box are VMware session probes, not RDP
- **4688 process-creation auditing disabled = hardening finding** (audit outcome: this host had it off, cascading into empty process_chains/session_activity): evidence-based check in the regen (Security log readable + zero 4688 rows) adds a WARN posture row + a hardening recommendation with the exact GPO path - **deliberately no verdict weight** (a missing log is a hardening gap, not compromise evidence; the v2.55 posture signal still keys on BAD rows only)
- E2E: fresh live elevated collection with the release build - local_admins 2 rows, userassist 160, shellbags 118 with zero strays, 4688 WARN fired, pooled modules all green
- Tests: `tests\test_v258.ps1` (22 checks - net-output parser against the real shape, orphan pattern vs all 6 strays, parse_needed probe, why-empty wiring, 4688 WARN-not-signal asserts, the worker-path smoke test)

## v2.57
- **plaso deep-timeline import + the analyst TODO sits next to the generated results**: Ophira's supertimeline weaves the artifacts its own parsers cover; plaso's log2timeline covers hundreds more (browser history, Jumplists, SRUM, registry AM/Cache...). Shipping a Python runtime was never on the table (portable kit, EDR flags unsigned bundles, and the EZ tools are already the fast live-Windows alternatives) - so plaso stays **analyst-side, opt-in, with the reminder placed where the work happens**:
  - **The TODO, in all three places the analyst looks**: a `parse_needed.csv` row ("supertimeline.csv (deeper: plaso)" - `log2timeline.py + psort`, raw input `raw\ (entire folder)`, exact command in HowToFinish) shown until `plaso.csv` exists; a report recommendation with the full procedure; and a `deep-timeline (optional): ...` console line right under the Parse-mode Done line - the generated results literally tell you the next optional step
  - **The import**: drop psort's l2tcsv output as `plaso.csv` in the case root and re-run `-Mode Parse` - `Import-PlasoTimeline` merges it into the master timeline as `Source 'plaso'` rows (Type from `sourcetype`/`format`, Actor = host, Entity = artifact filename, Detail = full desc), timestamps normalized to the weave format and re-sorted chronologically, legacy (pre-sourcetype) l2tcsv headers accepted, unparseable-date rows skipped instead of poisoning the timeline, and **re-import is idempotent** (prior plaso rows are replaced, native rows never doubled). Path resolution follows the sortment map (`csv\derived\supertimeline.csv` on current cases, flat on pre-2.42 ones) - found by E2E on the real case before it shipped
  - Zero new shipped dependencies; the regen logs `plaso import: N row(s) merged` and the TODO lines disappear once the import happened (nothing nagging about a completed step)
- Tests: new `tests\test_v257.ps1` (21 assertions - the three TODO placements + no-runtime statics, and the real importer against fixture cases: silent no-op without plaso.csv, modern + legacy l2tcsv headers, normalization/sort/map, bad-date skip, idempotent re-import with native rows preserved)

## v2.56
- **The report weaves the story - cross-links, file links, dedupe, an embed that keeps the dossier**:
  - **Entity cross-links**: new `Get-SectionAnchorForSource` maps every artifact source to the report section that shows its evidence - entity cards gain an **"appears in:" chip row** (each chip jumps to its section) and the per-source evidence table's Source cells are links too; a section with no anchor renders a plain chip. Entity cards now sort strictly by evidence-category count and the section says **"showing the top 12 of N multi-source binaries"** (with a linked pointer to the full CSV) when more exist
  - **Focus Parent resolution**: a Focus instance with no captured parent (legacy collect / attribution gap) now gets one from the 4688 `process_chains` rebuild keyed by image leaf - the "arrived via" story no longer dead-ends
  - **Clickable local file links**: new `ConvertTo-CaseFileLink` renders case files as `file://` links (plain text when the file does not exist, so a report copied off the analyst box degrades honestly) - the evidence index's 100+ CSV rows, the "Also in the case" block (supertimeline/siem/draft/verdict/layer/case.json/raw/collection.log), the Focus dossier's report/chain pointers and the entity context-window link are all clickable now (123 links on the real-case report)
  - **Public connections dedupe + attribution**: one row per destination (grouped by RemoteIp:Port, sorted by connection count) with a **Conns** count and a **"Talking processes"** column listing every distinct process with its PID - a process already tracked in the Connections section links to `#entities`
  - **Focus embed keeps the dossier**: the detection-surface banner (CORROBORATED/SUSPICIOUS/REVIEW) is now computed once in the engine, rides `focus_terms.json` (`VerdictHint*` fields) and renders at the top of the main-report embed - same verdict in both places; the **MASQUERADE WARNING** travels in the JSON too and shows in the embed when the name exists at multiple paths; the "Evidence by artifact" aggregate is a collapsed `<details>` (cap 30 with an "...and N more" note); each instance's "everything it did" is its own collapsed `<details>` with the per-section row cap raised 10 -> 25 plus a "showing 25 of N" pointer to the full dossier
- Tests: new `tests\test_v256.ps1` (28 static + behavioral assertions - anchor mapping, file-link round-trip incl. the missing-file fallback, dedupe/attribution statics, JSON banner fields, embed markup); `tests\_casehelpers.ps1` now self-extracts the new report helpers so all 13 render-fixture suites keep working; `tests\test_focus.ps1` (embed summary markup) and `tests\test_v231.ps1` (linked case_draft pointer) retargeted

## v2.55
- **The report tells the truth - seven lying bugs fixed** (found by auditing the fresh real-case report line by line):
  - **"Confidence 100%" was never a confidence** - the bar showed a capped sum of coverage weights, which reads as "100% sure it's malicious". The report banner, case draft and all console verdict lines now say **Evidence coverage: N% (how much of the case was collected, not a probability of compromise)** - the label finally matches the number
  - **The verdict pointed at leads that did not exist** - SUSPICIOUS cases with zero lead cards still said "work the leads below"; the pointer now falls back honestly ("review the Sigma findings and process scores if no lead met the threshold")
  - **Log-clearing was overclaimed** - ANY chronological logging gap rendered the recommendation "Security log clearing detected... critical anti-forensics indicator"; gaps can be log-full rollovers or an offline window. The recommendation now fires only when an actual clear/stop event (1102/104/'clear|stop') sits in the gap rows, otherwise the wording is the honest "Chronological gaps detected in event logs - verify whether an offline window explains these"
  - **The report showed the ANALYST's elevation as the endpoint's** - "Elevated: yes" came from `Test-IsAdmin` on whatever box rendered the HTML; the banner and the hardening recommendation now read `AdminElevated` from the case's own `case.json` (falls back gracefully for pre-v2.55 cases)
  - **Remote-endpoint entity cards hid the IP** - they rendered the remote host label with no address and no VT link; now the IP + VirusTotal deep link (matching every other section)
  - **Case-draft sources-hit count crashed silently on single-source cases** - `.PSObject.Properties` unrolled on 1-member objects (the PS 5.1 quirk); wrapped in `@()`
  - **MFT paths were corrupted as `C:.\Users\...`** - the parent-path join concatenated a leading `.\` instead of stripping it; mft_recent paths now resolve through `Join-Path` (supertimeline entities and report links carry real paths)
- **Sigma findings stop lying by volume**: (1) **RecordID dedupe** - two 4648-explicit-logon rules fire on the SAME event, so the real case showed 974 rows where 640 were double-counted events (one event now counts once across all rules, in both the report and the verdict); (2) **self-noise filter** - Ophira detecting Ophira (the kit's own collector/service activity, matched by collector PIDs captured at volatile time + kit paths) drops out of the timeline and the verdict instead of fabricating "suspicious" rows; (3) a **sigma volume signal** (>=100 deduped events/rule, gated) catches real storms the dedupe no longer inflates
- **Defender detections survive history**: `Get-MpThreat` only reports the current threat catalog - resolved detections vanish. Module 6.1 now parses **EID 1116** out of the collected Defender event log (threat name/severity/path/time) and merges both sources into `defender_threats.csv` (evtx rows preferred, `Source` column says which)
- **Process scoring rewards real leads**: an outbound connection to a **non-cloud public IP** (static Microsoft/AWS/Google/Cloudflare/Akamai range classifier - `Get-IpCloudClass`, also surfaced as a **Provider** column in the public-connections table) adds +2 on top of the public-conn credit, and the **HIGH threshold drops 7 -> 6** - the real-case xray.exe -> 64.74.163.69 proxy chain scored 4/MEDIUM under the old bar, now MEDIUM-with-teeth and reachable at HIGH
- **Triage leads no longer require a HIGH verdict to exist**: new medium-weight lead sources - sigma volume spikes (labeled "volume signal, review sample", never "malicious"), process-lineage chains from 4688 rebuild, MEDIUM-scored (>=4) processes, non-cloud outbound connections; cap raised 5 -> 8, crit-sorted first; the silent leads catch now logs its failure
- **Logon section shows the credential story**: new sub-tables for **4648 explicit-credential logons** (the strongest lateral-movement tell on a workstation - the section previously hard-filtered to 4624, so they were invisible) and **4672 special-privilege assignments**; two new verdict signals: **Security posture gaps** (floor 1 - BAD posture rows now carry weight instead of being report-only) and **Credential material exposure** (floor 2 - stored creds/WLAN keys/DPAPI material)
- Tests: new `tests\test_v255.ps1` (36 static assertions across all seven fixes + the four features); `tests\test_v224.ps1`/`tests\test_v241.ps1` fixtures extract the new shared helpers; `tests\test_v231.ps1` retargeted to the coverage wording

## v2.54
- **Evidence-index fix pack from the fresh live collection** ("why is the evidence index empty for NTUSER-related entries?"):
  - **module 8.8 ShellBags rebuilt**: the old run was `SBECmd -d C:\Users` - recursive, so it swept EVERY .DAT under user profiles (stale case copies in Temp included - evidence cross-contamination), while the module waited for an output named `shellbags*.csv` that SBECmd never produces (it names per-hive `jsmith_UsrClass.csv` etc., deduped to `0_jsmith_jsmith_*` on collision) -> shellbags.csv was NEVER built and the raw tool outputs leaked into csv root, showing in the evidence index as 0-row unknowns (NTUSER is 0 rows because ShellBags live in UsrClass.dat - the 104 real rows were sitting in the stray file). Now: parse the case's own saved hives (module 8.2) + stage live hives only for users without a saved copy, **per-run output dirs** (`--dedupe` always writes `Deduplicated.csv` - a second run used to overwrite the first's results), merge ALL outputs into `csv\shellbags.csv`, delete the temp tree. Verified with the real SBECmd: 110 shellbag rows, zero strays, zero leftovers
  - **UserAssist was always empty - two dead bugs**: the hardcoded Win7-era GUID list was brace-less and never matched the real `{9E04CAB2-...}` keys (fixed: enumerate `UserAssist\*` subkeys dynamically + exe/shortcut/muicache kind labels), and `ConvertTo-Rot13` only rotated LOWERCASE so the uppercase letters of properly-encoded names stayed garbled in every userassist.csv ever written (`Microsoft.Windows.Explorer` came out as `Zvpebfbsg`-half-decoded mush; fixed: true ROT13 both cases). Verified live: 158 rows with correctly decoded entries (`UEME_CTLSESSION`, `Microsoft.Windows.Explorer`, Firefox profile GUIDs)
  - **evidence index descriptions**: wildcard map keys (`logon_summary*`, `amcache_*`, plus `hayabusa_report` and `prefetch_parsed_Timeline`) replace the hardcoded jumplist special case - raw tool-output names no longer render with an empty "what it is" cell
- Tests: new `tests\test_v254.ps1` (14 checks - ROT13 round-trips incl. uppercase + digits, UserAssist dynamic-enumeration statics, module 8.8 through the real Run block with an SBECmd-faithful stub: saved-hives targeting + no `C:\Users` sweep + per-run output dirs + merge + no csv-root strays + temp cleanup + clean no-hives skip, index wildcard statics)

## v2.53
- **Focus engine (menu option 9) overhaul from the detonation-test feedback** ("typed svchost.exe, it printed a few lines, never finished, the folder was empty"): the engine matched every CSV row by calling a scriptblock per row per round, so a seed that matches thousands of rows (svchost) on a real-size case ground for effectively forever and wrote nothing (outputs only land after round 4). Now: one compiled alternation regex per round over **once-built lowercase row blobs** (per-file, built at load), a >40MB CSV skip with a note, load-progress lines, a 5000-hit cap with a refine-the-seed hint, and a 400-instance cap. Verified on the real dev-box case: `svchost.exe` seed -> 1898 evidence rows, 88 instances, full dossier + DOT in 156s (was: hung)
- **Focus engine new seed types: port, ip, ip:port** - a bare number seeds PID AND port candidates (whichever has data wins), `185.x.x.x:443` seeds both, a bare IP seeds the ip pivot. Ports match port-named columns exactly (`DestPort/DestinationPort/RemotePort/LocalPort/SourcePort/Port`); matched connection rows then pull the talking processes and remote IPs into the expansion chain. Verified live: the local v2rayN proxy port resolved xray.exe -> steam -> firefox with lineages in 82s. Zero-hit UX: prints what the engine matches + suggests the case's own beacon candidates instead of silently writing an empty dossier - **an empty result no longer clobbers an existing dossier**. OS-infra seeds (svchost etc.) print an upfront "matches every instance - refine with PID/path/hash" note. Prompt now reads "Name, PID, path, hash, IP, ip:port or port"
- **Auto-focus fallback** - the detonation case's LIKELY verdict came from hunt/beacon signals, and auto-focus only seeded on a HIGH process/YARA/IOC, so the report shipped with NO graph and NO correlation story ("i dont know why i thought we generated a graph for the suspicious processes"). The seed chain now continues: high hunt-rule Entity (exe/sys/dll) -> top beacon candidate (its Process, else `RemoteIp:Port` - the new seed type in production) -> top DNS beacon domain. A verdict >= SUSPICIOUS now always carries the activity graph + per-instance story
- **Front screen** - the "[1] IR team / [2] User" role quiz is replaced by **[1] Run - check this PC now** (the full Standard collection with the friendly owner DONE screen) and **[2] Advanced mode** (the full menu). `ROLE=owner|responder` in ophira.config.txt still short-circuits
- **Report columns stop hiding evidence** - `td.clip` no longer chops at 560px with an ellipsis behind a hidden double-click; cells wrap, and any cell whose preview is truncated grows a visible **[show all]** button (full text already rides `data-full`; click still copies). Print CSS hides the button
- **Two silently-dead parsers fixed** (found by re-parsing the dev-box case with current code): (1) **RECmd 2.x rejects the bundled flat `ophira-registry.bn`** (YAML syntax error -> every hive parse failed -> empty registry deep-dive since the RECmd 2.0 refresh); the batch is rewritten as `ophira-registry.reb` in the 2.x schema (same key coverage), and the consumer maps the new output columns (`KeyPath/ValueName/ValueType/ValueData/LastWriteTimestamp`) with old-schema fallback - verified 19,049 values from SYSTEM alone; (2) **chainsaw `analyse shimcache` was called without the required `-r` regexfile** (warns "No regex patterns defined" and emits nothing -> execution_timeline.csv and its report section never populated); the upstream insertion-time baseline ships as `tools\endpoint\chainsaw\shimcache_patterns.txt`, and when the amcache-enriched run aborts on an unresolvable amcache entry (observed on a real hive) the module retries shimcache-only
- **Noise**: hayabusa **"Potentially Malicious PwSh"** (fires on every AMSI-warning 4104 script block - 426 rows of deploy noise on the dev box, flooding the medium bucket and the sigma tables) demoted to informational via the shipped tuning mechanism (dedicated PS rules keep their levels; the case's timeline rows dropped 543 -> 102); hunt R1's live-path `Test-Path` is access-denied guarded (red console noise on in-use binaries); focus DOT export guards instances with an empty Image (red `Split-Path` errors)
- Tests: new `tests\test_v253.ps1` (8 checks - PwSh tuning entry + applied level, chainsaw patterns file + retry wiring, R1 guard, DOT guard, front-screen dispatch); `tests\test_focus.ps1` extended to 100 (port/ip:port seeds through the real core on the fixture case, zero-hit no-clobber, perf/cap statics, auto-focus fallback statics, show-all wiring); `tests\test_v238.ps1` retargeted to the front screen; `tests\test_v225.ps1` retargeted to the `.reb` batch (old `.bn` must be gone, >=25 KeyPath entries, mandatory fields)

## v2.52
- **Live-test hotfix (first real detonation run, WIN11 box)**: (1) **module 8.2 hive stat raced antivirus** - the NTUSER/UsrClass save checked `Test-Path` then a bare `(Get-Item $out).Length`, and on the detonation box the freshly reg-saved hive vanished in between (classic TOCTOU - on a post-detonation host the prime suspect is Defender real-time protection quarantining a hive that contains the malware's Run-key values), printing red `Get-Item : Could not find item` errors; the stat is now guarded (`Get-Item -LiteralPath -ErrorAction SilentlyContinue` + null-check, mirroring module 5.2's SYSTEM-hive pattern), all Test-Path/Remove-Item on the saved hive use `-LiteralPath` (a username containing `[` would previously have been wildcard-interpreted), and a vanished-after-save hive is reported as `saved hive vanished after save (AV quarantine suspected)` instead of failing silently; (2) **report focus reads printed red noise when no dossier existed** - `Get-Content ... | ConvertFrom-Json` under a bare try/catch produces a NON-terminating error that try/catch does not swallow: the "Triage leads" section read `focus\focus_terms.json` unconditionally (the v2.45 auto-focus legitimately doesn't seed when the verdict came from hunt-rule/beacon signals without a HIGH process), and the Focus section + case-draft reads had the same latent pattern - all focus JSON reads now carry `-ErrorAction Stop` so the catch actually silences them. Both issues were cosmetic (the collection and report completed fine); no behavior change otherwise
- Tests: `tests\test_v252.ps1` (7 checks - guarded stat + -LiteralPath sweep + AV-quarantine note in module 8.2, both hive sites, 5.2 pattern intact, every focus JSON read terminating under its try/catch)

## v2.51
- **`-Mode Watch` / menu `[W]` - live detonation monitor**: a read-only rolling diff of what changed on the live host since the last tick (default 15s, `-WatchInterval`, Ctrl+C to stop) - new processes with cmdline + parent (`[PROC]`), new external TCP connections per process with the beacon engine's private-IP filtering (`[NET]`, Get-NetTCPConnection with a netstat fallback for old Windows), new autoruns (Run/RunOnce values + new auto-start services, `[AUTORUN]`), and Defender detection-count deltas (`[DEFEND]`). Tick 1 is a silent baseline; nothing is written to disk, the host is only sampled like the volatile phase. Non-admin runs degraded with a warning. This is the "what is the malware doing right now" view between detonation and collection
- **Correlation cues in the Focus dossier** (new **Correlation notes** banner + console `[note]` lines + `focus_terms.json`/`focus_instances_detail.json` + the main-report Focus embed): **dormancy wake-up** - earliest amcache/BAM/shimcache execution artifact >= 7 days before the first in-window process telemetry ("the binary ran long before this window - dormant persistence or an old install waking up"); **execution mismatch** - prefetch run counts >= 5 and > 3x the in-window process-creation events ("logging gap, short window, or telemetry tampering" - report-only by design, short windows make it FP-prone as a verdict signal)
- **Integration**: `New-CaseIocExport` also writes a **STIX 2.1 bundle** (`raw\analysis\ioc_export_stix.json` - indicator objects for sha256/ipv4/domain with case attribution and malicious-activity labels) for direct MISP/OpenCTI import, and round-trips through the existing STIX reader; **fleet hash pivot** - Analyze now builds `fleet_hashes.csv` (SHA256, name/path, host count, host list, multi-host flag, sorted worst-first) + a "Fleet hash pivot" section in `fleet_report.html` + a loud console line: the same binary on multiple hosts is the lateral-movement shortlist
- **QoL pack**: **copy-all-IOCs button** on the defanged indicator block; **`@media print` stylesheet** so report.html -> PDF is light-theme and nav-free; **`-ExitVerdict`** opt-in switch (exit code = verdict level rank: 0 clean/inconclusive, 2 SUSPICIOUS, 3 LIKELY, 4 COMPROMISED) at both the -Mode and Collect exits for fleet scripting; **`-Mode SeedIocs -SeedValue <hash|ip|domain>`** validates format, dedupes against the existing feed and appends with attribution - pre-test IOC seeding without hand-editing `tools\iocs.txt`
- Tests: new `tests\test_v251.ps1` (16 checks - mode/param/menu/dispatch/exit-verdict statics, Watch diff-state + degrade wiring, SeedIocs through the real function (hash/ip/domain append, duplicate + garbage rejected, feed untouched), STIX through the real `New-CaseIocExport` (valid bundle, 3 indicators, correct patterns) + **round-trip: the exported bundle ingests through the real `Get-IocList` STIX reader**, fleet/QoL statics); `tests\test_focus.ps1` extended to 83 (dormancy fixture: 96-day-old amcache row; execution-mismatch fixture: 99 prefetch runs vs 4 events; notes rendered in dossier + detail JSON + report embed); `tests\test_v229.ps1` dispatch expectation updated for the `-ExitVerdict` block after the mode switch

## v2.50
- **EID pack - four more Sysmon event classes become detections (v2.48 template: parse -> focus join -> hunt rule -> verdict)**: **EID 25 ProcessTampering** -> `csv\logs\sysmon_proc_tamper.csv` (collected raw since v2.20, never parsed - this is Sysmon itself flagging hollowing/herpaderp image swaps: near-zero FP because no heuristics are involved) + hunt rule **R30 Process image tampering (hollowing)** (T1055.012, high) + per-instance dossier section + red `TAMPER` graph chip; **EID 9 RawAccessRead** -> `csv\logs\sysmon_raw_access.csv` + **R31 Direct volume access** (T1006, high for user-path readers, medium for system tools with a verify-expected note - raw `\\.\` reads are the locked-hive credential-theft / anti-forensics tell) + per-instance section + supertimeline weave; **EID 19/20/21 WMI filter/consumer/binding** (19 newly collected, 20/21 were raw-only) -> `csv\logs\sysmon_wmi.csv` + **R32 WMI event subscription persistence** (T1546.003, high, deduped per consumer/filter name, filter query + consumer destination in the evidence) + rows join the per-instance **Persistence** section by the registering process's ProcessGuid; **EID 26 FileDeleteDetected** merges into the existing `sysmon_file_delete` parse - hosts whose Sysmon admins chose no-archive mode emit 26 instead of 23 and previously showed zero deletion evidence; **EID 16 ServiceConfigurationChange** (unfilterable, always logged) -> hunt rule **R33 Sysmon configuration changed** (T1562.001, high - retuning Sysmon mid-incident is anti-forensics). R30/R31/R32 join the floor-2 hunt-technique verdict signal; collect list gains 9/16/19/26
- **No-Sysmon conclusion spine (the tool concludes without Sysmon)**: **shimcache** (AppCompatCache in the already-collected `raw\registry\SYSTEM.hiv`) is now parsed analyst-side via AppCompatParser in `-Mode Parse` -> `csv\artifacts\shimcache.csv` ("executed from" evidence that survives prefetch/amcache deletion) with a `parse_needed.csv` row so the gap is honest; **AppCompatParser added to the Setup catalog** (it was named by `parse_needed.csv` for RecentFileCache but never downloadable - that latent gap is fixed too, and RecentFileCache.bcf now actually parses to `recentfilecache.csv`); the Focus engine gains an **execJoin** - prefetch (file + parsed run counts), amcache (SHA1 + first-seen), BAM/DAM last-exec and shimcache matched per instance by image/leaf (no ProcessGuid needed) into a per-instance **Execution artifacts** section, so the dossier answers "what did this binary do + when else did it run" on hosts with zero Sysmon - it flows into `focus_instances_detail.json` and the main report embed; new coverage row **Execution artifact spine (prefetch/amcache/BAM/shimcache)**; the report's no-Sysmon recommendation reworded to the zero-footprint policy (observation + what the owner would gain, never an action Ophira takes)
- Tests: new `tests\test_v250.ps1` (28 checks - parsers/sortment/evidence/verdict/weave/coverage statics, R30-R33 through the real `New-HuntFindings` with dedup + high/medium split + name dedup + emitted-once fixtures, focus Tamper/RawDisk/Exec joins + WMI persistence join + red-TAMPER chip wiring, Parse-mode shimcache/recentfilecache wiring, AppCompatParser catalog); `tests\test_focus.ps1` extended to 80 (tamper fixture on the respawned instance, prefetch/amcache/BAM/shimcache exec-spine joins with a notepad negative, dossier + DOT + report-embed rendering); `tests\test_v235.ps1` retargeted to the merged 23/26 parse; `tests\test_v248.ps1` id-list/chip/secMap expectations updated

## v2.49
- **The bundled Sysmon config is gone (policy: zero endpoint footprint, enforced)**: `tools\sysmon\ophira-sysmon.xml` (shipped since v2.22 as a "deploy it yourself" reference) is removed - the tool never installs, configures, or touches anything on the endpoint, it parses whatever Sysmon telemetry the host's own config already produces. The report's Sysmon config-gap hint now states the observation without pointing at a kit file: it names the missing event classes (EID 10/8/17/18) and which rules run blind, for the Sysmon owner to act on. README's "Deploy Sysmon" section replaced with a factual "Sysmon telemetry" paragraph listing the EIDs the parsers consume. Setup's tool inventory no longer mentions a config
- **IOC feedback loop (case -> fleet memory, analyst-side)**: new `New-CaseIocExport` in the shared regen pipeline - high-confidence case indicators only (HIGH `flash_process_scored` verdicts -> SHA256 via `process_hashes`, YARA-hit binaries -> SHA256, high-severity `beacon_candidates` -> IP, high `dns_beacon_candidates` -> domain), deduped per value and echo-suppressed against the feeds already loaded on the analyst machine. Writes `csv\derived\ioc_export.csv` (Kind/Value/Source/Detail) + `raw\analysis\ioc_export.txt` in the exact `iocs.txt` dialect (`<value> # kind - source: detail`), so arming future collections is copying one file into `tools\iocs\` - every subsequent collection xrefs it via the existing feed path. **Consumer upgrade**: `New-IocHits` gains a fourth xref - feed hashes x `process_hashes.csv` -> `ioc_hits_hash.csv` + floor-2 verdict signal (until now feed hashes only matched live processes in the flash check; now a hash from a prior case hits any host where that binary ever executed, even if deleted); hash hits join the defanged report IOC block, evidence index documents both new artifacts, the report's IOC section prints a fleet-memory pointer when an export exists
- **R3 - uncapped DOT graph export**: the Focus engine writes `focus\focus_graph.dot` alongside the SVG - same layered model (direct parents -> instances -> children -> artifact chips incl. INJECT/THREAD/PIPE) but ALL instances/children and 25 chips per instance vs the SVG's 12/14/8 caps, with red `inject` edges between tracked instances; opens in any Graphviz viewer for chains bigger than the SVG can draw
- Tests: new `tests\test_v249.ps1` (22 checks - config removal + hint rewording statics, `New-CaseIocExport` through the real function (HIGH hash in with feed-echo suppressed, medium beacon out, LOW excluded, iocs.txt dialect + round-trip through the real `Get-IocList`), feed-hash xref through the real `New-IocHits`, DOT wiring); `tests\test_focus.ps1` extended to 72 (digraph written with all instances + injection edges, benign pipe excluded); `tests\test_v222.ps1` retargeted (config-existence checks -> removal checks + no-kit-pointer hint); `tests\test_v248.ps1` xml checks dropped

## v2.48
- **R2 - injection/pipe correlation pack (the dossier now sees cross-process attack techniques)**: module 4.3 parses **Sysmon EID 8 CreateRemoteThread** -> `csv\logs\sysmon_remote_thread.csv` (SourceImage/TargetImage/SourceProcessGuid/TargetProcessGuid/StartModule/StartFunction, cap 2000) and **EID 17/18 PipeCreated/PipeConnected** -> `csv\logs\sysmon_pipes.csv` (both EIDs added to the collect list; EID 8 was collected-raw-only before, 17/18 were never collected); the bundled `ophira-sysmon.xml` (v2.48) gains `<CreateRemoteThread>` (AV/VM noise sources excluded, kept wide otherwise - injection INTO lsass is the signal) and `<PipeEvent>` (stock service pipes + Chromium IPC excluded) blocks, so hosts running the kit config start producing this telemetry on the next collect; old cases degrade gracefully (coverage row shows the gap, joins just return nothing)
- **Focus engine: per-instance injection/pipe joins** - `CrtIn` (remote threads INTO the instance = being injected), `CrtOut` (threads it created in other processes = injecting) joined by a new column-specific guid filter (EID 8 carries `SourceProcessGuid`/`TargetProcessGuid` and no PID column, so the standard filter cannot join it), `Pipes` via the standard ProcessGuid join; each instance's deep-dive gains **Cross-process injection INTO this instance** / **Remote threads created in OTHER processes** / **Named pipes** tables, the activity graph gains `INJECT<-` (red chip), `THREAD->` and `PIPE` chips plus **red cross-instance injection edges** when both ends of an EID 8 row resolve to tracked instances; injection rows expand the entity set like any other source (the OS-infra guard keeps explorer/svchost-class partners evidence-only); everything flows into `focus_instances_detail.json` and the main report's Focus embed
- **Hunt rules R28 + R29**: **R28 Cross-process injection (remote thread)** (T1055) - high, one finding per source->target pair (deduped), start function/module in the evidence, lsass targets named as the credential-dump tell, self-injection (same image both ends) skipped; **R29 C2-style named pipe** (T1095) - high for known C2 pipe families (`msagent_`, `mssecsms`, `pipy_`, `postex_`, hex-suffixed `status_` - Cobalt Strike-class SMB beacon channels, deduped per pipe name), medium for any pipe created by a process in a user-writable path; both feed the floor-2 hunt-technique verdict signal via the high-rule regex
- **Timeline + report**: EID 8 rows weave into the master timeline as `remote thread (Sysmon 8)` (actor = injector, entity = target) and pipes as `pipe created/connected (Sysmon 17/18)`; evidence index documents both new CSVs; sortment map covers them; new coverage row **Injection/pipe telemetry (Sysmon 8/17/18)**; the v2.22 Sysmon config-gap hint now names EID 10/8/17/18 when all three structured sources are absent on a Sysmon-present host
- **Canary: pipe plant** - the battery now creates + connects a self-labeled `canary_msagent_f00d` named pipe (NamedPipeServerStream + same-process client, disposed immediately; consent text updated), which fires R29's C2-family rule and proves the EID 17/18 telemetry channel; the scorecard gains an **R29** row (R28 printed n/a - a real remote thread is too invasive for a canary)
- Tests: new `tests\test_v248.ps1` (38 checks - parsers, sortment/evidence/coverage/verdict/config-gap statics, sysmon xml blocks, R28/R29 through the real `New-HuntFindings` with dedup + lsass + self-injection + family/medium/benign pipe fixtures, focus joins/chips/red-edge wiring, canary plant + scorecard row); `tests\test_focus.ps1` extended to 70 (EID 8 + pipe fixtures: CrtIn/CrtOut dossier sections, INJECT/THREAD/PIPE chips, red cross-instance edge, benign `wkssvc` negative, detail-json persistence, report embed of all new sections)

## v2.47
- **Correlation depth pack (the Focus dossier gets the full story per instance)**: (1) **ancestry walk-up** - each target instance's parent chain is followed up to 6 generations through Sysmon EID 1 (`ParentProcessGuid` + image match, parent rows must predate their child so same-name siblings/self-rows don't win), 4688 (`ParentProcess`) and the live snapshot (`PPID`, resolved via the instance's own EID 1 row when the parent already exited) - rendered as "Arrived via: outlook.exe <- pdfconv.exe (14:01) <- svhost32.exe (14:02)" and the graph's parent column shows the full chain; (2) **persistence joins per instance** - services, 7045 installs, scheduled tasks, 4698 task installs, autoruns run keys + startup folders are name/path-joined into a per-instance **Persistence** section + `PERSIST` graph chip (the no-Sysmon safety net: these artifacts are the only instance-level evidence there); (3) **C2 beacon joins per instance** - `beacon_candidates`/`dns_beacon_candidates` matched by image into a per-instance **C2 beaconing** section + `BEACON` chip; (4) **target/relative instance split** - instances of the seeded entity separated from chain relatives in the console, dossier and instance tables, and same-path respawn gaps >= 5 min are narrated with time-scoped intervening evidence ("respawned after 5h38m (re-dropped by pdfconv.exe / persistence: service install (7045))"); (5) **hex/decimal PID dedup** - 4688 records `NewProcessId` as hex (`0x15f4`) while Sysmon uses decimal (`5620`): the same instance appeared twice and respawn/lineage narrations split across the twins - the dedup key now canonicalizes to decimal
- **R4 - the focus pipeline is canary-proven**: `-Mode Canary` runs the real `Invoke-FocusCore` on the planted `canary_ngrok.exe` against the fresh case and scores an 8th row **FOCUS auto-dossier** (FIRED = dossier built with hits; MISS = terms written but empty; BLIND = no live snapshot / EID 1 telemetry) - the engine is now self-tested like R1-R27
- Tests: `tests\test_focus.ps1` extended to 61 (ancestry walk-up incl. grandparent + exited-parent resolution, 7045 + run-key persistence joins, per-instance beacon cadence, respawn narration, report embed of all new sections, canary focus-row wiring); fixed stale test fixtures en route (beacon CSV now carries the real v2.20 schema with a name-less flow-attributed row proving the IP pivot, drop/DEL chips reordered ahead of NET/DNS so the cap keeps the highest-value evidence)

## v2.46
- **Rule tuning: 4648 explicit-logon rule demoted to medium** (`Sec_4648_Med_ExplicitLogon_SuspProc`, via the shipped `ophira-level-tuning.txt` mechanism). The rule fires on ANY 4648 explicit-credential logon that spawns powershell.exe/wmic.exe - on an admin workstation that is every deploy/WinRM/runas action (196 highs on the clean dev box, flooding the timeline and the report's high bucket). YAML content filters were rejected: the noise IS the detection shape, so any filter would hide real Mimikatz-style use too. Medium keeps every event visible in the timeline with ATT&CK tags intact while the verdict stays unaffected (the v2.44 storm gate already held it at weight 0); on a quiet host a real explicit-logon abuse still shows, and hunt rules R8-R27 carry the high-precision detection weight. Verified with a full-bundle rerun on the live case evtx: highs drop 198 -> 2 (only the host's own real Defender/AV alerts remain)
- Tests: `tests\test_v245.ps1` extended (shipped tuning list includes the 4648 entry)

## v2.45
- **Auto-correlation: the dossier builds itself** (`-Mode Focus` engine split into wrapper + in-session core): after every collection/Parse, if the scoring called a process malicious (correlation score HIGH) - or a YARA high/critical hit or a live IOC fired - the focus dossier builds automatically, so every case ships with the "everything it did" story pre-assembled. Skipped when the analyst already focused something manually (their pick wins) and on clean cases with no seed (zero cost there). The engine additionally persists `focus\focus_instances_detail.json` (per-instance ProcessGuid/PID joins + the activity graph SVG) so the general report embeds the correlation without re-computing it
- **Decision-first report**: new **"Triage leads - decide these first"** section directly under the verdict banner - up to 5 ranked lead cards (HIGH process verdicts with their score evidence, YARA hits, high-severity C2 beacons, high hunt rules, IOC hash matches), each with identity, why it was flagged, corroboration chips (the evidence categories from entity correlation) and a link into its evidence section / the full correlation story. The verdict banner gains rank-specific **Do now** actions (isolate / preserve RAM / work the leads) and every contributing signal is a clickable anchor to its evidence section. The Focus section now embeds the **activity graph + per-instance "everything it did" tables** (children/network/DNS/DLLs/registry/file events/drops/deletions) inline in the main report
- **Shipped rule tuning actually applies (v2.41's was silently inert)**: root-caused with the real `hayabusa-4.1` binary - hayabusa 4.x does NOT read `level_tuning.txt` at scan time (it's only an input for `hayabusa level-tuning`, which rewrites the rule files, and full-line comments abort its parser). The tuning list now ships as `tools\endpoint\hayabusa\ophira-level-tuning.txt` (survives rules refreshes) and `Apply-ShippedRuleTuning` physically rewrites the `level:` lines in the matching rule yml files after Setup and after every `-Mode UpdateRules` (UTF8-safe round-trip). Applied to the shipped rules: the two v2.41 clean-host storms (`Suspicious Service Path`, `Antivirus - Relevant File Paths Alerts Signature`) now genuinely ship informational - verified with a full-bundle rerun on the live case evtx (clean box: no more AV-path/Service-Path highs; the remaining highs are the 196-explicit-logon single-rule storm that the v2.44 verdict gate holds at weight 0, plus the host's own real Defender/AV alerts, which stay)
- **R5 USB-trail self-reference fix**: values pointing into the case folder (`...\OPHIRA_*\raw\...` - the parser's own .lnk preserves) no longer count as "non-C: drive references"
- Tests: new `tests\test_v245.ps1` (11 checks - shipped tuning file format/wiring, Apply-ShippedRuleTuning behavior incl. UTF8 round-trip and comment skipping, USB self-ref negative + real-reference positive); `tests\test_focus.ps1` extended to 54 (auto-focus trigger wiring + manual-wins guard, focus_instances_detail.json sections, leads section rendering, focus embed graph + per-instance tables through the real `New-HtmlReport`); `tests\test_v241.ps1` retargeted to the new tuning file

## v2.44
- **Clean-host verdict FP fixes from the first live case** (v2.42 run on a real dev box declared LIKELY COMPROMISED on clean telemetry - every contributor root-caused in the case data): (1) **sigma-high gets the crit storm gate** - a single high rule can no longer carry verdict weight at any level (the live box fired 196 events from ONE 4648-explicit-logon rule on its own admin activity); >=3 events from >=2 distinct rules earns floor 2, single-rule storms stay report-only as a weight-0 signal row that names the `-Mode Tune` escape hatch. (2) **Keylogger YARA rule proximity-gated** - `OPHIRA_Suspicious_Keylogger_Strings` required GetAsyncKeyState + SetWindowsHookEx + `keylog` anywhere in the file, so Electron bundles tripped it (it hit OpenCode.exe on the clean host); the rule now demands the API pair within 8KB of each other and the keyword within 32KB - import tables and keylogger code regions cluster, app bundles don't. Verified with the real `yr.exe`: clustered blob matches, scattered-string blob and OpenCode.exe itself are clean. (3) **R22 timestamp-forgery exclusions** - Windows servicing stages binaries in `WinSxS\Temp\InFlight` ($Si = catalog time, FILE_NAME birth = staging time - the skew is legitimate), browser updaters re-create binaries under `\updated\` / versioned `\Application\<ver>\` dirs (amcache remembers the old file, hence false "ran before it existed"), Store VFS lives under WindowsApps, and `.lnk` copies keep their original $Si (870-day "skews" on Start-Menu shortcuts are normal) - the birth-skew and ran-before-born checks now run on PE files outside those paths only; future-birth stays unconditional and the same skew in a user path still flags. (4) **`Test-IsUserWritablePath` anchored** - `C:\Intel`/`C:\AMD`/`C:\Windows\Tasks` match at the drive root only (unanchored `\Intel\` flagged Intel's signed graphics service running from the Store VFS) and `\\WindowsApps\\` is never user-writable (TrustedInstaller-only)
- **E2E verified on the live case**: `-Mode Parse` over the saved v2.42 case with the stale pre-fix YARA row dismissed - verdict drops LIKELY COMPROMISED -> SUSPICIOUS (only the host's real Defender detections keep floor 2) and all 9 hunt timestamp-forgery FPs disappear; future collections never produce the YARA FP (fresh rule) or the writable-path flag
- Tests: new `tests\test_v244.ps1` (15 checks - storm-gate statics, R22 exclusion wiring, YARA proximity conditions, Test-IsUserWritablePath behavior incl. the exact live-case Store-VFS path, and real `yr.exe` behavioral scans on clustered vs scattered fixtures, skipped when yr.exe is absent); `tests\test_v241.ps1` extended to 20 (single-rule 196-event high storm -> weight 0 with no escalation, multi-rule high pair -> floor 2); `tests\test_v222.ps1` extended to 20 (WinSxS InFlight / browser-updater / Edge versioned-dir / .lnk fixtures not flagged, same skew on a user-path PE still flagged)

## v2.43
- **Config-driven analysis window (owner handoff)**: `ophira.config.txt` gains `LOGWINDOW=` (`30d`/`3m`/`90h`/`0` = all/start date), `LOGSTART=` / `LOGEND=` (explicit dates) and `LOGHOURS=` (plain-hours alias) - pre-fill before sending the folder to a system owner and their collection covers your window with zero prompts on their side. Keys bind only when the matching flag wasn't explicitly passed (flags always win), validation stays in `Resolve-LogWindow` (garbage exits loudly at startup, end-before-start rejected), and the config re-reads on every launch so elevation/-SimpleUI relaunches inherit it free. The SimpleUI DONE screen now prints `Checked: <resolved range>` so the handoff screenshot proves the window took effect. Precedence: `LOGSTART > LOGWINDOW > LOGHOURS` (default stays 168h = 7 days)
- **Structured Sysmon EID 11 (FileCreate) + EID 23 (FileDelete)**: the data was already collected (raw + evtx export) but never parsed - now `csv\logs\sysmon_file_create.csv` / `sysmon_file_delete.csv` (Image, TargetFilename, ProcessId, ProcessGuid, Hashes, Archived; caps 5000/2000). This is the definitive per-instance "what files did this process drop / clean up" source: the Focus engine's ProcessGuid joins pick it up automatically - each instance's deep-dive gains **Files created** / **Files deleted (anti-forensics / cleanup evidence)** tables, the activity graph gains DROP/DEL chips, both sources weave into the master timeline (`file created (Sysmon 11)` / `file deleted (Sysmon 23)`), the evidence index documents them and the structured-telemetry coverage row counts EID 11. Also fixes an unroll quirk: single-row guid joins now stay arrays (`@(& $guidFilter ...)`) so `.Count` never goes `$null` on 5.1
- Tests: `tests\test_v235.ps1` extended to 49 checks (config keys + flag-precedence guards, `30d`/`0`/explicit start-end pairs through the real resolver, SimpleUI range line, EID 11/23 wiring incl. weave + map + focus joins); `tests\test_focus.ps1` extended to 32 checks (EID 11 file-drop join by ProcessGuid with a benign-row negative, EID 23 anti-forensics section, DROP/DEL graph chips)

## v2.42
- **CSV sortment** (the flat `csv\` folder is organized): one `name->category` map (single source of truth, ~90 entries) routes every known case CSV into `csv\<cat>\` - `volatile\`, `persistence\`, `network\`, `logs\`, `artifacts\`, `defender\`, `memory\`, `context\` (mirroring the module categories) plus `derived\` for everything `Invoke-RegenerateOutputs` rebuilds (supertimeline, entities, hunt findings, IOC hits, parse_needed). `Save-Rows` writes mapped, native-tool outputs (`--csv`/`-o` args) point at their mapped folder, unknown names stay flat. **Nothing breaks**: `Import-CaseCsv`/`Test-CaseCsv` read flat-first-then-mapped, so old flat cases, every report/verdict/fleet/focus consumer and all fixture tests keep working unchanged; read-side joins that used to assume flat get an explicit flat-first fallback. The evidence index, focus scan and fleet indicator harvest recurse the tree now; the canary scorecard reads through `Import-CsvFlatMapped` (flat-first, works on pre-sortment result zips)
- **Report enrichment**: the Master timeline section now renders the **newest 150 supertimeline events inline** (newest first) with a client-side text filter (entity/detail/source/actor) - the CSV pointer stays for the full chronology. The Connections/entities section expands to the **top-12 multi-source binaries** with a **+-30 min context window (15 events)** around each first-seen, and each entity card now names the exact `-Mode Focus -ProcessName <entity>` command to build its per-instance dossier. `case_draft.txt` gains a **FOCUSED ANALYSIS** paragraph when a focus dossier exists in the case (indicator, hit/instance/round counts, pointer to `focus\focus_report.html`), and stale `csv\<name>.csv` source references across report sections now resolve through the sortment map
- Tests: `tests\test_v242.ps1` (19 checks - mapped write, flat fallback for old cases, unknown-name flat rule, worker whitelist, hayabusa/coverage/canary/evidence/focus wiring, timeline table + entities expansion + narrative focus paragraph through the real `Get-CaseNarrative`); shared `tests\_casehelpers.ps1` gives every fixture suite the sortment helpers; v214/v215/v223/v224/v227/v233 expectations updated for subfolder paths

## v2.41
- **Clean-host verdict FP fixes** (clean systems were reporting LIKELY COMPROMISED): (1) **Defender-channel sigma rows no longer double-count** - a Defender alert used to feed BOTH the sigma-critical signal (floor 3) AND the Defender-detection-history signal (floor 2) from the same underlying event, so one old Defender alert declared compromise. Defender rows are now excluded from the sigma counts; the dedicated Defender signal (floor 2, SUSPICIOUS) is the single voice for AV detections. (2) **Sigma-critical is gated**: floor 3 only fires on a *storm* (>=3 events from >=2 distinct rules - real incidents trip many critical rules at once); a single noisy crit rule demotes to floor 2. Verified live: running the full 4,984-rule bundle against a clean dev box fired `Suspicious Service Path` x23, `Suspicious Service Name` x2, `Antivirus - Relevant File Paths Alerts Signature` x4 and one Defender crit rule - all previously verdict-weighted. (3) **Those three rules are now demoted to informational** in the shipped `tools\endpoint\hayabusa\rules\config\level_tuning.txt` (they stay visible in the timeline, lose verdict weight; malicious service installs remain covered by the 7045 rule family)
- **Focus dossier: per-instance deep-dive + activity graph**: sysmon registry (EID 13) and file-time (EID 2) parsers now capture `ProcessId/ProcessGuid`, image loads (EID 7) add `ProcessId` - so the engine can join **everything one instance did**: child processes (by ParentProcessGuid), network connections, DNS queries, loaded DLLs, file-timestamp events and registry writes (by ProcessGuid, PID fallback when no GUID). Each instance gets its own "everything it did" section in `focus_report.html` with per-source tables (25 rows each). New **layered SVG activity graph** (pure inline SVG, zero dependencies): parents -> instances (red) -> children (amber) -> artifact chips per instance (network/DNS/DLL/file/registry, blue), deterministic layout, caps at 12 instances / 14 children / 8 chips per instance with +N-more nodes
- Tests: `tests\test_v241.ps1` (15 checks - FP gating through the real `Get-CompromiseVerdict` with three synthetic timelines: lone Defender crit = SUSPICIOUS, multi-rule crit storm = LIKELY COMPROMISED, single-rule crit pair = SUSPICIOUS; shipped tuning + parser wiring); `tests\test_focus.ps1` extended to 29 checks (per-instance guid joins + SVG graph assertions)

## v2.40
- **Focus engine** (`-Mode Focus`, menu option 9; replaces the flat `-Mode Process` pivot, which remains as an alias): seed with a process **name, PID, path fragment or hash** and the engine iteratively expands the entity set across every collected CSV - name â†’ path â†’ hash â†’ parent/child processes â†’ DLLs â†’ network, plus **remote-IP pivots** so beacon/connection evidence that never carries the process name (e.g. `beacon_candidates.csv` keyed by IP) is pulled into the chain. Hard caps keep it sane: 4 rounds, ~60 path/name terms, 12 hashes, 20 IPs, and an **OS-infra expansion guard** (explorer/cmd/svchost/lsass/... are matched as evidence but never become seeds). Hash seeds auto-resolve to path/name via process_hashes/entities/amcache; PID seeds resolve via the live snapshot + 4688/Sysmon history (hex `0x...` and decimal both handled)
- **Multi-instance + masquerade handling**: entity groups are keyed by normalized path + hash, so N instances of one binary group together while a same-name binary at a different path (`C:\Windows\System32\malware.exe` vs `C:\Users\...\malware.exe`) splits into its own group with an explicit MASQUERADE WARNING. Instances are listed once each (deduped across sources, enriched from whichever source carries more: PID, ProcessGuid, start time, parent, user) - the live snapshot contributes PID/PPID, Sysmon EID 1 contributes GUID/parent/user, 4688 contributes account/history
- **Instance-identity collectors (A0)**: Sysmon EID 1 now captures `ProcessId/ProcessGuid/ParentImage/ParentProcessGuid`, EID 3 and EID 7 capture `ProcessGuid`, EID 22 adds `ProcessGuid`, and 4688 adds `NewProcessId` + creator `ProcessId`. These are the join keys that let a dossier attribute network/DLL/file/registry events to a *specific instance* instead of just a name. Cases collected before v2.40 (or without Sysmon) run in a **flagged degraded mode** - the dossier and console say instance attribution is limited instead of pretending
- **Outputs**: `focus\` inside the case folder - `focus_report.html` (standalone dark-theme dossier: identity groups, instances, activity chain filtered from the master timeline, per-section evidence with a detection-surface verdict hint CORROBORATED/SUSPICIOUS/REVIEW), `focus_hits.csv`, `focus_chain.csv` (timeline filtered to the entity, oldest-first, 500 cap), `focus_instances.csv`, `focus_terms.json` (seeds, expansion state, degraded flag). `report.html` gains a **Focus nav section** rendering the summary whenever a focus dossier exists in the case
- **Auto-Parse**: the Analyze wizard now detects a *single* case (a `case.json` folder, one zip, or a folder holding exactly one `OPHIRA_*.zip`) and routes it straight into the parse flow - completing everything `parse_needed.csv` flagged as analyst-finishing and regenerating report/verdict/focus in one step. Multi-zip folders still do the fleet merge
- Tests: `tests\test_focus.ps1` (27 checks - iterative expansion incl. IP pivot, masquerade split, instance dedupe/enrichment, chain filtering, guard, degraded mode, PID seeding, A0 wiring); `tests\test_v216.ps1` PART 4 ported from the pivot to the focus engine

## v2.39
- **Fix: 4624/4625 accounts swallowed the message** (report "Account @ Source" showed raw event text on real hosts): `Get-FilteredEvents` collapses whitespace, but the parser captured `[^\r\n]+` - on collapsed messages that runs to the end of the event. Captures are now label-bounded (`Account Name: (.*?) Account Domain: (.*?) Logon ID:`), `AccountDomain` is captured (spaces kept - `NT AUTHORITY` intact), and the report renders `DOMAIN\user @ ip`. Fixture now uses a collapsed single-line message - the old fixture had newlines, which is why this escaped the suite
- **Supertimeline = gathered evidence only**: hayabusa Sigma results, hunt findings, session attribution and logging-gap analysis are no longer woven into `supertimeline.csv` - scanner conclusions stay in their own report sections. The report's timeline section is now a compact pointer to `csv\supertimeline.csv` + `-Mode Timeline` (the 10,000-row JSON embed is gone - report.html shrinks by megabytes on busy cases)
- **Report drill-downs, same file**: sigma drill-down blocks now embed **all** matched events per rule (capped 5,000 rows total, details text to 800 chars - full text stays in the per-rule CSVs) rendered client-side with text filter + level filter + 50/page pager; ATT&CK technique rows are click-to-expand showing the actual matched events (up to 25 per technique)
- **Click-to-copy everywhere**: one shared mechanism - truncated cells carry the full text in `data-full`; **click = copy the raw value** (toast confirms), **double-click = expand the cell in place**. Applied to decoded PowerShell commands, sigma details and all future truncation points
- Tests: `tests\test_v239.ps1` (23 checks); v214/v216/v224/v234/v235 updated for the evidence-only weave, the pointer section and the JS-rendered drill-downs

## v2.38
- **NTDS.dit is never touched, by policy**: the Full-preset DC copy of `ntds.dit` (module 8.14) is removed entirely - no file reads, no VSS copies, no raw saves. The evidence index now states the policy explicitly. The DC *role fingerprint* (registry key `HKLM\...\Services\NTDS\Parameters` existence check only) is retained for role detection - it never opens the file or its data
- **Wording**: role gate options are now `[1] IR team` / `[2] User`; all owner-facing completion messages say "the IR team" instead of "the security team"
- **Setup creates the IOC feed folder**: `tools\iocs\` (gitignored - feeds are per-engagement) is now created by `-Mode Setup` with a README.txt documenting the accepted formats (STIX 2.x bundle, MISP JSON export, plain `iocs.txt`), so the offline IOC xref is discoverable
- Tests: `tests\test_v238.ps1` (12 checks) - wording sweep, zero NTDS file-interaction code with the policy comment + retained role fingerprint, Setup folder/README wiring

## v2.37
- **Fix: svchost audit FP on stock Windows** (caught by the first live run on a real host): `ServiceDllMissing` fired for `nsi` in the `LocalService` group - stock Windows legitimately has NO `Parameters` key for it. The audit now distinguishes "Parameters key absent entirely" (skip - stock-legal; svchost simply cannot load that member) from "Parameters key exists but has no ServiceDll value" (flag - broken/tampered registration)
- Tests: `test_v236.ps1` extended (20 checks) - nsistub negative + stubbed `Test-Path` so the gate is exercised deterministically

## v2.36
- **Svchost masquerade detection**: new module 1.7 (VOLATILE, runs even on Quick) audits every live `svchost.exe -k <group>` against the registry source of truth (`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Svchost`) and each member service's `Parameters\ServiceDll` -> `csv\svchost_audit.csv` (`Type/Group/Service/PID/Path/Detail`): **UnregisteredGroup** - svchost running with a `-k` group that is not registered at all (the classic svchost-disguise tell; high); **OutOfPathServiceDll** - a registered group member whose ServiceDll lives outside System32/SysWOW64 (svchost-hosted persistence in a user-writable path; high); **ServiceDllMissing** - group member without a ServiceDll value (broken or tampered registration; medium); **UnregisteredModule** - live module enumeration per svchost process flags unsigned/non-Microsoft DLLs that are not registered ServiceDlls (Microsoft-signed and System32/SysWOW64/WinSxS modules exempt; degrades silently without elevation; medium, 40-row cap)
- **Hunt rule R27** `Svchost masquerade indicator` (T1036.005) consumes the audit CSV - the high tells (unregistered group / out-of-path ServiceDll) join the floor-2 hunt-technique verdict signal; coverage row + evidence-index entry added
- Tests: `tests\test_v236.ps1` (19 checks) - module 1.7 through the real Run block (stubs for registry groups, ServiceDll paths, live processes, loaded modules + signatures; negatives for in-path w32time, MS-signed and system DLLs), R27 severities/entities/tags through real `New-HuntFindings`, verdict/coverage/index wiring

## v2.35
- **Flexible analysis window**: new `-LogWindow` accepts hours (`168` or `72h`), days (`30d`), months (`3m` - real `AddMonths`), `0` = all available, or an explicit start date (`2026-09-01` / `2026-09-01 08:00`); `-LogStart`/`-LogEnd` support exact ranges. Precedence `-LogStart > -LogWindow > -LogHours` (back-compat untouched), invalid input exits loudly with usage instead of silently running wide. The window caps EVENT-LOG analysis (`Get-FilteredEvents`/`Get-EventDataRows` gain a native `EndTime` filter) exactly like `-LogHours` did - raw evidence copies stay full-range; hayabusa runs `--start-timeline`/`--end-timeline` with the resolved range. The resolved window shows in the menu header, the [L] range toggle drops back to hours mode, caveat/recommendation wording reflects the actual range, `case.json` records `LogStart`/`LogEnd` and `-Mode Parse` adopts them so analyst-side regeneration matches the endpoint's window
- **Deploy window plumbing**: `-DeployLogWindow` flows through the deploy worker to every target's remote invocation; the deploy wizard's advanced prompt accepts any window format (hours, `30d`, `3m`, `0`, or a date) validated with the same parser
- **Deploy wizard back-navigation**: the deploy wizard (targets -> credentials -> depth -> push tools -> share -> advanced -> confirm) is rebuilt as a step loop - every prompt accepts `B` to redo the previous answer, `B` at the first step cancels back to the task menu, and the confirm screen accepts `B` to walk back. Also fixes the share prompt to actually use the configured default on ENTER (it previously pulled back instead, contradicting its own prompt)
- **Capacity bumps for busy servers**: report timeline preview embeds the newest 10,000 supertimeline rows (was 2,000) with a 1,000-row render cap (was 500); `supertimeline.csv` total cap raised 60,000 -> 120,000 (per-source weave caps unchanged - 24 sources x 5k balances under the new total)
- Tests: `tests\test_v235.ps1` (36 checks) - window parser through the real resolver (units, dates, garbage, 0=all, precedence, end-before-start), EndTime wiring via captured `Get-WinEvent` filters, worker seed / hayabusa / case.json / adopt / deploy plumbing, wizard step-loop + back sentinel, cap bumps

## v2.34
- **Interactive timeline preview**: report.html gains a "Timeline preview" section (nav: Timeline) - the newest 2,000 `supertimeline.csv` rows are embedded as JSON and browsable client-side: text filter over actor/entity/detail/type, from/to date range, per-source dropdown, newest-first rendering with a 500-row display cap and a shown/loaded status line. No server, no dependencies - the full chronology stays in `csv\supertimeline.csv` (Excel/Timeline Explorer) and `-Mode Timeline` remains the tool for windowed CSV exports with per-source/busiest-minute/actor summaries
- **Release packaging**: `.github/workflows/release.yml` - pushing a `vN.N` tag builds a distribution zip (Ophira.ps1, RUN-OPHIRA.bat, README, CHANGELOG, LICENSE, `hosts.txt.example`) with a script-version-vs-tag gate, generates SHA256SUMS over every file, extracts the matching CHANGELOG section as release notes, and publishes a GitHub Release via `gh`. Tools are NOT bundled (Setup downloads them); CI keeps validating every push
- `hosts.txt.example` ships in the kit (all examples commented - the deploy wizard's parser ignores `#` lines, so first run re-prompts instead of probing bogus targets)
- Tests: `tests\test_v234.ps1` (22 checks) - timeline preview through the real `New-HtmlReport` (JSON embedding, quote escaping, source dropdown, empty-timeline degrade), release workflow wiring, hosts example safety

## v2.33
- **Tunnel & remote-access hunt pack (R23-R26)**: hands-on-keyboard attackers almost always land through a remote-access tunnel; until now Ophira only caught those incidentally. New module **8.16 remote access sweep** builds `csv\remote_access.csv` (`Type/Name/State/Path/Detail`): one Win32_Service enumeration flags tunnel tools (ngrok, cloudflared, tailscale, chisel, ligolo, frpc/frps, gost, revsocks) and dual-use RA tools (AnyDesk, ScreenConnect/ConnectWise, TeamViewer, RustDesk) as installed/running services + records `sshd` presence; TermService `ServiceDll` must be `termsrv.dll` or the row is an RDPWrap-class tamper; `administrators_authorized_keys` + per-profile `.ssh\authorized_keys` hashed (SHA256) with non-empty key content raw-copied to `raw\ra_logs\`; RA tool install/log dirs (AnyDesk `.trace/.ad`, ScreenConnect session data, TeamViewer `Connections_incoming.txt`, RustDesk) preserved to `raw\ra_logs\` (vendors rotate these fast)
- **Hunt rules**: R23 *Remote-access tunnel binary active* - high when running as a process, installed as a service or seen in a 7045 service-install (T1572/T1543.003), medium when only file-presence evidence (mft_recent/amcache); R24 *Remote-access tool present* - medium report-only (dual-use, T1219), deduped across services.csv and remote_access rows; R25 *RDP ServiceDll tamper* - high (T1112); R26 *SSH authorized_keys present* - high for populated files only, empty/comments-only stays silent (T1098.004). R23/R25/R26 feed the floor-2 verdict via the existing hunt-technique signal
- **Canary battery**: plants `canary_ngrok.exe` (renamed cmd copy kept alive through collection - fires R1/R1b AND R23's live-process leg), registers + removes a `canary_tunneld` service pointing at it (the 7045 event remains for R23's service leg and validates the telemetry channel), and plants one labeled line in `administrators_authorized_keys` (prior file state restored or file removed after - fires R26). Scorecard gains R23 / RA service-install telemetry (7045) / R26 rows; R25 printed n/a (TermService tamper too invasive even for a canary). Consent text updated
- Tests: `tests\test_v233.ps1` (32 checks) - module 8.16 through the real Run block (fixtures for services, RDP tamper, per-profile keys, RA logs; benign svchost negative), R23-R26 through real `New-HuntFindings` (all severities, dedupe, ATT&CK tags), verdict/coverage wiring, canary plants/scorecard/restore

## v2.32
- **Cross-host canary (`-Mode Canary -Target <ip>`)**: the self-test now exercises the lateral story end-to-end - enables audits on the TARGET remotely (incl. **Detailed File Share**/5145, the piece the pilot found missing), SMB session (target-admin credentials when provided, canary_test fallback) with a labeled `canary_lateral.exe` write to the target admin share (arms R12), remote Standard collection via the deploy path, then a B-side scorecard: 4624 type-3 / 5145 capture / session-attribution join / **R12 fired**, with target audits restored after. Unreachable target degrades to the single-host canary
- **Fix: 4624/4625 parse took the Subject section instead of New Logon** - `Account` was often `-`/machine account and `LogonId` was the subject's (often `0x0`), so session attribution keyed on the wrong session. Now parses the New Logon section + captures `SubjectAccount` separately (anchoring past Win11's trailing `Linked Logon ID`)
- **Fix: 5140/5145 `LogonId` mapped to a non-existent field name** (`SubjectUserLogonId` - the real field is `SubjectLogonId`): share-access rows never carried a session id, so they could never join session attribution on ANY host. Both caught by the first live cross-host runs
- Tests: `tests\test_v232.ps1` (22 checks) - lateral wiring/ordering/restore, 4624 parse fix through real module 4.1 (incl. the Linked-Logon-ID trap), 5145 field-name mapping

## v2.31
- **Narrative case draft**: new `Get-CaseNarrative` turns the verdict + hunt findings into a plain-language executive draft (`case_draft.txt` + a "Case draft" section under the verdict in report.html): assessment line, WHAT THE EVIDENCE SHOWS (strong signals with details, weight-2 as "also seen"), BEST LEADS (high-severity detections with ATT&CK tags), WHAT THIS ASSESSMENT COULD NOT SEE (missing coverage + absence-is-not-proof), CAVEATS. Machine-generated starting point for the analyst's report - deterministic template, explicitly marked "edit before use"; degrades to an honest note when the verdict engine didn't run
- Tests: `tests\test_v231.ps1` (12 checks) - draft content through the real function (strong/notable/leads/caveats/coverage-missing), no-verdict path, regen + report + index wiring

## v2.30
- **RDP bitmap cache raw copy** (module 4.4): `Terminal Server Client\Cache\*.bmc` tiles -> `raw\rdp_cache` - screen fragments of what INBOUND RDP sessions displayed (what the attacker saw and did over RDP); analyst-side viewing via RdpCacheStudio (report raw-pointer updated)
- **Fleet inventory**: `case.json` now records the collection `Preset`; `fleet_hosts.csv` gains a Preset column; `-Mode Analyze` prints a VERDICTS distribution line (per-verdict host counts) in the summary
- Tests: `tests\test_v230.ps1` (9 checks) - module 4.4 cache copy through real module code (.bmc only, count logged, viewer hint), metadata/inventory wiring

## v2.29
- **Detection canary (`-Mode Canary` / menu [C])** - self-test the whole pipeline on one host: with explicit consent (lab/validation only) it enables Process Creation + 4688-cmdline + script-block logging (capturing prior state; restored afterwards unless `-KeepLogging`), plants self-labeled test activity (renamed cmd copy, `canary_test` user created + privileged-group added + removed, 10-tool recon burst, benign certutil fetch), runs a Standard collection, then prints a scorecard: **FIRED** / **MISS - data present but rule silent (file this)** / **BLIND - no telemetry (reason)** for R1b/R6/R10/R13 + pipeline total + case verdict. Planted artifacts cleaned up
- **Fix: R6 account lifecycle was dead on real hosts** (first canary run caught it): module 4.1 only merged 4624/4625 into `security_auth_events` - the 4720/4722/4724/4726/4728/4732/4735/4756 family stayed in raw `security_events`, so R6 never saw an account event outside fixtures. The account-management family now parses (TargetUserName) into `security_auth_events` alongside logons
- Tests: `tests\test_v229.ps1` (33 checks) - canary wiring/consent/restore/battery/scorecard + module 4.1 auth-merge fixture

## v2.28
- **AmcacheParser 2026+ split-CSV merge** (second pilot-redeploy finding): AmcacheParser 2026.5 writes split outputs (`amcache_UnassociatedFileEntries.csv`, `amcache_DriveBinaries.csv`, ...) and no longer a single `amcache.csv`, so module 8.4 reported "produced no output" and every downstream consumer (IOC SHA1 xref, hunt R3 static, entity correlation, YARA targets) ran blind. The file-entry family (ApplicationName-headered splits) is now merged back into `csv\amcache.csv` (DriveBinaries fallback) before the existing IOC xref
- Pilot redeploy validation with v2.27: kit-root seed live (hayabusa/amcache/RBCmd all run on endpoints), NTDS.dit VSS copy succeeds under parallel SRUM load (40MB), R1b + structured EID1 in place
- Tests: module 8.4 merge covered in `tests\test_v227.ps1` (27 checks total)

## v2.27
- **Real-host pilot fixes** (first live-host run: Server 2025 DC + Win11 over WinRM deploy; four real bugs found and fixed):
  - **Worker tools blackout**: `Get-KitRoot` fell back to CWD; deploy-spawned workers inherit `C:\Windows\System32`, so every tools-dependent module (hayabusa, chainsaw, Amcache/RBCmd, hunt packs) silently skipped on remote endpoints while local runs (CWD = kit folder) worked by accident. Kit root is now seeded into workers via the shared preamble
  - **Deploy with empty `-CaseID` broke remote runs**: `-CaseID ""` collapsed in the outer `powershell.exe -Command` re-parse, `-CaseID` swallowed `-LogHours` and parameter binding died (exit 1, "no result zip"). `-CaseID` is now only added when non-empty
  - **Parallel VSS snapshot contention**: concurrent `esentutl /vss` copies (SRUM module 5.3 x NTDS module 8.14 in different workers) race on the VSS snapshot set - one failed with no detail. New `Copy-LockedFile` helper (retry with backoff + real esentutl error in the log) used by SRUM, NTDS.dit and the browser-DB fallback
  - **Renamed LOLBins invisible at rest**: live R1 only sees running processes. New structured **Sysmon EID 1** parse (`csv\sysmon_proc_create.csv`: Image/OriginalFileName/CommandLine/User) + hunt rule **R1b** - executed name vs `OriginalFileName` identity mismatch (winupd.exe-running-Cmd.Exe class), high severity, floor-2 verdict signal, deduped; EID 1 events also woven into the master timeline with an `ORIGINAL NAME:` highlight
- Tests: `tests\test_v227.ps1` (23 checks) - R1b through the real hunt function (fires/mutes/dedupes; caught an `.exe`-suffix comparison bug pre-release), Copy-LockedFile retry+logging, Get-KitRoot seed override, deploy guard + wiring

## v2.26
- **IOC feed ingest (STIX/MISP) + widened xref**:
  - `Get-IocList` now also reads **`tools\iocs\*.json`** - drop STIX 2.x bundles or MISP exports (direct or response-wrapped) into the folder; hashes/domains/IPS/filenames parse into the same internal lists (`tools/iocs/` gitignored). No network, no API keys - works air-gapped; every hit is attributed to its source feed
  - **New-IocHits** (in the shared packaging/Parse pipeline): feed domains x Sysmon DNS queries (`ioc_hits_dns`), feed IPs x historical connections (`ioc_hits_network`), feed filenames x $MFT exact-name matches (`ioc_hits_mft`); verdict signals (floor 2) for DNS/network and known-bad filename on disk; new indicators join the defanged report block
- **Credential-exposure sweep (module 8.15)**: auto-logon (user + password PRESENT/absent - value not copied to CSV), WLAN profiles with `key=clear` capture -> `raw\wifi`, DPAPI Credentials/Protect blobs -> `raw\vault` (analyst-side decrypt), shallow LSASS-dump hunt over known drop spots (recorded, never copied), browser **Login Data** + `Local State` added to the browser raw copy -> `credential_sweep.csv` + report snapshot table
- **Evidence manifest + chain of custody**: manifest header gains Packaged-UTC, scope and custody notes (case zip = evidence unit, keep the zip hash with case notes); script + every file SHA256'd as before
- Tests: `tests\test_v226.ps1` (19 checks) - STIX/MISP parsing, feed attribution, DNS/network/MFT xref precision, credential sweep + manifest + wiring

## v2.25
- **Analyst deep-dive pack**:
  - **`-Mode Timeline` pivot** (menu [T]): `-Path <case> -TimelineStart 'yyyy-MM-dd HH:mm' -TimelineEnd ...` filters the master timeline (UTC) to a window -> `csv\timeline_<start>_<end>.csv` + console summary (by source, busiest minutes, top actors). The "someone reported weird activity at 14:00" workflow as a one-command mode
  - **RECmd batch registry deep-dive** (Parse mode): new whitelisted-everywhere EZ tool (Setup catalog) runs the bundled **`tools\recmd\ophira-registry.bn`** batch (~30 curated keys: autoruns/persistence, IFEO/AppInit/Winlogon, services+drivers, USBSTOR, Lsa, RDP Terminal Server Client, TypedPaths/RunMRU/RecentApps, MuiCache/TrayNotify) over every saved hive -> `csv\registry_recmd.csv` (Hive/KeyPath/ValueName/Value/LastWrite)
  - **EvtxECmd full evtx->CSV** (Parse mode, Setup catalog, analyst tools folder): converts every exported evtx into `csv\evtx_ecmd\<log>.csv` for timeframe deep-dives beyond the EID-filtered endpoint parses (stays out of the master timeline - it is the full-fidelity drill-down layer)
  - Report case meta + evidence index updated; batch file ships in the kit and is AV-resilient (text only)
- Tests: `tests\test_v225.ps1` (20 checks) - Timeline mode end-to-end (window edges, swapped range, empty case), Parse-mode RECmd/EvtxECmd execution with mapped output, structural wiring

## v2.24
- **Master timeline** - `csv\supertimeline.csv` rebuilt as the one-file chronology of EVERYTHING (KAPE-timeline style): ~25 source adapters weave logons, 4688/4698/5140/5145, Kerberos/DS, all Sysmon structured telemetry (network/DNS/image-load/ProcessAccess/registry/file-time), prefetch, amcache, $MFT births, USN bursts, browser history/downloads, LNK, ShellBags, recycle bin, BAM, StartupInfo, WER, Office MRU, session activity, IIS requests, hunt findings and logging gaps into a normalized schema (`Timestamp, Source, Type, Actor, Entity, Detail`), UTC-normalized and sorted; per-source caps + 60k total cap; hayabusa sort-csv dedupe. Analyst opens ONE file and filters to any timeframe ("weird activity at 14:00")
- **Correlation tightening**:
  - Module 5.5 now prefixes the drive letter on MFT paths (`\Users\...` -> `c:\Users\...`) so entity correlation joins on full paths instead of falling back to leaf names
  - Report Connections: top entity cards gain a **context window** - everything happening +/-15 min around the binary's first seen, pulled from the master timeline (capped 8 rows; entity FirstSeen converted to UTC to align with the timeline - timezone-skew bug caught by test on a UTC+3:30 host)
- Evidence index: supertimeline description upgraded to the master-timeline role
- Tests: `tests\test_v224.ps1` (15 checks) - 9-source weave fixtures (schema, sort, normalization, per-type adapter output), MFT drive fix, context-window rendering incl. out-of-window exclusion

## v2.23
- **KAPE parity pack** - closes the meaningful gaps vs [kapefiles](https://github.com/ericzimmerman/kapefiles) targets (bulk folder copies, raw NTFS internals and consumer artifacts deliberately not taken):
  - **Module 4.10 Application log**: crashes (1000/1001/1002), MSI installs (1033/11707/11724) -> `application_events.csv` + `Application.evtx`; merged into the supertimeline. Crashed attacker tooling surfaces here
  - **Module 8.13 Host extras**: **StartupInfo** per-session app launches (`System32\WDI\LogFiles\StartupInfo` XML parse -> `startup_info.csv` + raw), **WER crash reports** (ProgramData + per-user, Report.wer parse -> `wer_reports.csv`), **QuickAssist/RemoteHelp** temp artifacts (AitM/scam tradecraft marker), **PCA** (`Windows\appcompat\pca` - Win11 last-exec evidence), **RecentFileCache.bcf**, **MOF** dir, **local GroupPolicy/GroupPolicyUsers** dirs (GPO-script persistence surface), **WSL dotfiles** (.bash_history etc.) -> `raw\extras\`
  - **Module 8.14 Server logs**: DNS + DHCP audit logs raw copy, **SYSVOL Policies** (capped), **NTDS.dit VSS copy** gated on DC role + Full preset (esentutl /vss, same pattern as SRUM; hash extraction is analyst-side only) -> `raw\server\` + `server_logs.csv` inventory
  - **ASEP sweep (2.6) gains SDB check**: custom shim databases (`AppCompatFlags\Custom` / `InstalledSDB`, HKLM+HKCU) - classic rare-legit persistence
  - parse_needed gains RecentFileCache -> AppCompatParser row; coverage row for host extras; whitelisted parsers `Get-StartupInfoRows` / `Get-WerReportRows`
- Tests: `tests\test_v223.ps1` (17 checks) - StartupInfo/WER parser fixtures, live 4.10 Run block, structural wiring incl. NTDS gate

## v2.22
- **Bundled recommended Sysmon config** (`tools\sysmon\ophira-sysmon.xml`): lean commented config enabling exactly what Ophira parses - process creations w/ hashes (1), file-time changes (2), network (3), image loads (7), **ProcessAccess filtered to lsass targets** (10 - LSASS-dump signal without the noise), **registry hot keys** (Run/IFEO/ms-settings/services - UAC bypass + persistence), DNS queries (22). Install one-liner in the header (`sysmon64.exe -accepteula -i ophira-sysmon.xml`); Ophira itself stays read-only - you deploy it
  - Setup kit inventory points at the file; README gains a "Deploy Sysmon" section
  - Report hunt section flags the **config gap**: Sysmon present but no EID 10 telemetry -> hint to deploy the bundled config (the LSASS/registry/beacon rules run blind without it)
- **Hunt rule R22 - timestamp forgery indicators** (T1070.006, medium, report-only): scans every executable in `mft_recent` with three O(1) checks:
  - **future-birth** - $Si birth after collection time (+1d margin; backdated or clock-skewed)
  - **ran-before-born** - amcache evidence predates the claimed birth by >24h (executed before it "existed")
  - **$Si-vs-FILE_NAME skew** - Created0x10 vs Created0x30 disagree by >90 days (classic backdated-$Si signature)
  - Sysmon EID 2 events for the same file cited as corroboration
- Module 5.5 now projects `CreatedFN` (FILE_NAME birth, Created0x30) into `mft_recent` alongside the existing $Si `Created`
- Tests: `tests\test_v221.ps1` unchanged; new `tests\test_v222.ps1` (15 checks) - R22 fixtures per check + negatives, config XML validity + filter sanity (lsass include, hot keys, unfiltered DNS)

## v2.21
- **Role presets + correlation spine**
  - **Host role detection** (`Get-HostRole`, startup): DC (NTDS registry key), WebServer (InetStp/W3SVC), else Workstation; shown in the menu banner + collection log, recorded in `case.json` (`Role`) and `fleet_hosts.csv` (+ fleet-report host table)
  - **`-Preset DC` / `-Preset WebServer`** force the role modules on; Standard/Full **auto-enable** the role pack on a detected DC/IIS host (menu can untick, Quick/Flash never carry it)
  - **Module 4.9** (DC role): Kerberos + directory events via `Get-EventDataRows` - 4768 (PreAuthType), 4769 (TicketEncryptionType), 4771, 4776, 4662 (replication GUIDs), 5136 (AD object changes) -> `security_kerberos.csv` + `security_ds_access.csv`; honest skip-note when audit policy is off
  - **Module 8.12** (web role): inetpub LogFiles + HTTPERR + applicationHost.config raw copy; new whitelisted `Get-IisW3cRows` W3C parser -> `iis_requests.csv` + `iis_anomalies.csv` (500 bursts, suspicious URIs, POSTs to upload paths, headless POSTs)
  - **Hunt rules R16-R21**: R16 **DCSync** - 4662 Get-Changes by a user account (high, floor 2); R17 **Kerberoasting** - >=10 RC4 TGS to distinct SPNs per source (medium); R18 **AS-REP roast** - 4768 without pre-auth (medium); R19 **password spray** - >=10 distinct accounts failing from one source across 4771+4625 (high, floor 2); R20 **webshell chain** - w3wp/tomcat/httpd spawning interpreters (high, floor 2); R21 **web anomalies** (medium, report-only)
  - **Session attribution** (`New-SessionAttribution`): 4624 LogonId x 4688/5145 SubjectLogonId joins -> `session_activity.csv` - process creations and admin-share writes attributed to the logon session (account + source IP + logon type); report "Attributed activity" table + account-entity evidence
  - **Process lineage** (`New-ProcessChains`): parent-child graph from 4688 + live PPID map; ancestry chains for flagged binaries (HIGH/MEDIUM verdicts + high hunt findings) -> `process_chains.csv` + report "Process lineage" table (`explorer.exe -> winword.exe -> powershell.exe` style stories)
  - **Entity correlation grows**: 4688 executions, admin-share staged files, IIS anomalies as new binary categories; Kerberos/DS/attributed activity as new account evidence; **fixed v2.19 ordering bug** - hunt findings now run BEFORE entity correlation, so the `hunt` category is fresh in a single pass
  - Coverage rows (Kerberos/DS, Web, session/lineage), SIEM unchanged, evidence index documents all 6 new CSVs
- **Win7/PS 2.0 parse-compat sweep**: removed every PS3+ operator (`-in`/`-notin` -> `-contains`/`-notcontains`, 18 sites) and PS5-only `::new()` (5 sites) - the whole script now PARSES under stock Win7's PowerShell 2.0, so the friendly PS<5 gate + WMF 5.1 guidance renders everywhere instead of parser errors; regression-checked in `test_v221.ps1`; README gains an OS support matrix
- Tests: `tests\test_v221.ps1` (36 checks) - role detection via cmdlet shadowing, preset role packs, R16-R21 fixtures, session attribution, lineage reconstruction, W3C parser, compat greps

## v2.20
- **APT depth**: structured event parses + hunt rules R8-R15
  - **Structured parses** via new `Get-EventDataRows` helper (named EventData fields from the event XML, newest-first, capped; added to the worker whitelist):
    - `security_proc_events.csv` - 4688 process creations (account, process, command line, parent; empty CommandLine = cmdline audit policy off, rules degrade to parent-child chains)
    - `security_task_install.csv` - 4698 task installs with the action command; `security_share_access.csv` - 5140/5145 (share, target name, source IP, access list; capped 8000)
    - `sysmon_process_access.csv` - EID 10 (LSASS-access data source); `sysmon_registry.csv` - EID 13 (UAC-bypass/persistence); `sysmon_file_time.csv` - EID 2 (timestomping)
    - `defender_config_events.csv` - 5001 real-time-protection off / 5007 config changes
  - **Hunt rules**: R8 **LSASS access** - non-system process opens lsass.exe w/ core-process allowlist (high); R9 **Officeâ†’interpreter chain** - WINWORD/EXCEL/OUTLOOK parent spawning cmd/powershell/wscript/mshta/rundll32... (high); R10 **proxy-execution LOLBin command lines** - encoded commands, certutil download/decode, mshta remote, comsvcs minidump, regsvr32 scriptlet (high) + bitsadmin/msiexec-remote/wmic-create (medium); R11 **UAC bypass** - ms-settings shell\open\command registry hijack (medium); R12 **admin-share executable staging** - 5145 WriteData of exe/dll/ps1... on ADMIN$/x$ (high); R13 **discovery command storms** - per-account recon-tool bursts (medium); R14 **Defender tamper** - RT disabled / exclusion changed (high); R15 **timestomping** - EID 2 creation-time changes (medium)
  - R8/R9/R10/R12/R14 join R1-R4 as **floor-2 verdict signals** (signal text updated); R11/R13/R15 are report-only leads
  - SIEM export gains `hunt_finding` records (high+medium); evidence index documents all 7 new CSVs; new coverage row "Structured telemetry (4688 / Sysmon 10-13)"
- **Fleet lateral-chain stitching**: each host's `security_share_access.csv` source IPs joined against every other host's `net_interfaces.csv` â†’ `fleet_lateral_chain.csv` + console summary + fleet-report "Lateral movement chains" table (host A â†’ share â†’ host B); hunt hits now surface as fleet HuntHit high-priority findings
- Hygiene: removed stray `Ophira_dbg.ps1` / `SQLite.Interop.dll` from repo root; `tests\test_v220.ps1` (26 checks)

## v2.19
- **Hunt pack** (`New-HuntFindings`, R1-R7) - technique-based detections ported from Velociraptor-style logic â†’ `hunt_findings.csv` (Rule/Severity/Entity/ATT&CK/Evidence) + report "Hunt findings" section:
  - R1 **renamed LOLBin** (T1036.003): embedded version-info identity vs filename against the BinaryRename LOLBin table (cmd/powershell/mshta/regsvr32/rundll32/certutil/...)
  - R2 **DLL side-load live** (T1574.002): Sysmon EID 7 proxy-DLLs (version.dll, winmm.dll, dbghelp.dll...) loaded from user-writable paths + unsigned-outside-Windows variant
  - R3 **DLL side-load static** (T1574.002): system-DLL name planted in a user-writable path (amcache/MFT/EID 7 union)
  - R4 **downloaded-then-executed** (T1105/T1204.002): browser downloads Ã— execution evidence
  - R5 USB execution trail, R6 account-created + group-change, R7 RDP-in from public IP (report-only)
  - R1-R4 are high-precision â†’ **floor-2 verdict signals**; all findings feed entity correlation as a `hunt` category
- **New artifacts**: Sysmon EID 7 parse (`sysmon_image_load.csv`), BAM/DAM last-exec (`bam_lastexec.csv`), USB device history (`usb_devices.csv` + setupapi.dev.log raw), Office File MRU (`office_mru.csv`), local admins (`local_admins.csv`), audit policy â†’ posture rows, UAL .mts raw copy
- **Module 7.2 live memory triage** (opt-in, admin): minidumps of flagged processes only (cap 10, >1.5GB skipped, LSASS/security-critical excluded, 2GB/10GB-disk budgets) via `MiniDumpWriteDump` â†’ YARA over the dumps â†’ `memory_live_scan.csv` + report section (catches injected/unpacked code disk scans miss; dumps are Volatility-readable)
- Coverage doc: README now maps Ophira vs Velociraptor's built-in Windows artifacts (full/partial/live-only/niche)
- Fixed: `@($list)` around generic lists in hunt emit (PS 5.1 "Argument types do not match")

## v2.18
- **Connections: cross-source entity correlation** (`New-EntityCorrelation`, runs at packaging + in `-Mode Parse`):
  - **Binaries** joined across ~16 artifacts (flash verdict, running processes, hashes, amcache+IOC, prefetch, services/tasks/autoruns/ASEP persistence, connections, beacons, SRUM usage, YARA, LOLDrivers, MFT created, sigma alerts) â†’ `entities_binaries.csv` with evidence-category counts, first/last seen, hashes, SRUM bytes
  - **Accounts** joined across logon events (types/failures/sources), RDP sessions, RDP-out MRU targets, console history, brute-force â†’ `entities_accounts.csv`
  - **Remote endpoints** joined across connections, beacon flags, brute-force sources, RDP targets â†’ `entities_remotes.csv`
  - Report "**Connections - correlated entities**" section: top multi-source binaries as expandable story cards, account-activity + remote-endpoint tables, and a "**Top network consumers (SRUM)**" table finally surfacing the ~30-day per-app byte history
  - Report-only (no verdict changes); graceful when sources are missing
- **Repo trim**: removed upstream test fixtures/docs from bundled rule packs (~21 MB / 883 files; deepest path 229â†’211 chars - GitHub ZIP no longer hits MAX_PATH when extracted with `tar -xf` or 7-Zip)
- **`\\?\` long-path hardening** in push packaging + remote tool extraction
- README: "Get the kit" (git clone / `tar -xf` / 7-Zip) + "Testing on a VM" guide (MalwareBazaar sample recipe, iocs.txt hash prep, beacon + ransomware simulators)
- Real-case fix: empty `Image`/`ProcessPath` values no longer abort correlation; SRUM device-style paths (`\device\harddiskvolumeN\`) normalize to drive letters

## v2.17
- **Hotfix**: `Get-LvlRank` (plus `Split-TagList`/`Get-TacticLabel`) promoted from nested-in-`New-HtmlReport` to top-level functions - v2.16's `New-SigmaRuleLogs` called it from top-level scope and every collection printed `CommandNotFound` errors at the sigma-rule-logs step (rule CSVs were still written; only the worst-first index sorting broke). Caught on Windows Server 2025, present everywhere. Regression guard added: the test suite asserts these helpers are top-level (column-0 definitions) and the live full-run was re-verified
- Test harnesses updated to declare the (now top-level) helper dependencies explicitly

## v2.16
- **Sigma rule logs**: one CSV per matched rule under `csv\sigma_rules\` (time, host, event ID, RecordID, details) + `index.csv`; `report.html` Sigma section now has per-rule drill-down - expand a rule to read its matched events inline
- **`-Mode Tune` gains `[V]`iew / `[ED]`it**: locates the rule's .yml in the bundled rules by RuleID and opens it in Notepad (ED waits for close); edits apply on the next run
- **`-Mode Process`** (new mode + menu item 9): single-process pivot over a collected case - name, path fragment or hash; auto-pivots hash â†’ path â†’ name; groups evidence by artifact type â†’ `csv\process_pivot.csv`
- **`tools\` split**: `tools\endpoint\` (shipped via Deploy `-PushTools`: hayabusa/chainsaw/yara/EZ parsers/loldrivers/winpmem, ~72 MB zip) vs `tools\analyst\` (vol3, SQLECmd â€” never shipped); Setup downloads into the right folder; tool discovery is recursive so existing layouts keep working
- **AV-resilient push packaging**: Defender flags some bundled Sigma `.yml` files and blocks `Compress-Archive` entirely â€” `-PushTools` now zips per-entry, skipping AV-blocked files with a visible skip count; remote extraction does the same
- Parse mode refactored onto shared `Open-CaseSession` (also used by Process mode)

## v2.15
- **`-Mode Parse`** (new mode + menu item 8): analyst-side completion of a collected case â€” re-runs the raw-driven parsers from your kit (AmcacheParser/RBCmd/PECmd/LECmd/JLECmd/SQLECmd, chainsaw execution history, hayabusa detection pack) against the case's `raw\` evidence, then regenerates supertimeline, verdict, SIEM export and `report.html`; zip inputs are repacked in place. Closes the contractor flow: endpoint does what it can, one command finishes the rest
- **`csv\parse_needed.csv`**: for every missing artifact â€” parser, .NET requirement, whether the raw evidence shipped, and the exact way to finish it (endpoint-only vs `-Mode Parse`); shown in the report evidence index
- **`case.json` records the endpoint's .NET inventory** (`DotNet`: Framework 4.x release + .NET 9 desktop runtime presence) â€” EZ parsers need 4.x, SQLECmd needs .NET 9
- **Full-preset full-NTFS preservation**: module 5.5 keeps unfiltered `mft_full_<drive>.csv` / `usn_full_<drive>.csv` under `raw\analysis\` for analyst-side work; auto-skipped when the endpoint has <10 GB free (Standard/Quick stay lean)
- Verdict confidence in Parse mode now uses the **endpoint's** recorded elevation (not the analyst PC's)
- Shared `Invoke-RegenerateOutputs` (New-Package + Parse mode) and `Invoke-BrowserIocXref` (module 8.7 + Parse mode)

## v2.14
- **DNS beaconing** (module 4.8 + 4.3): Sysmon EID 22 DNS queries parsed â†’ `sysmon_dns.csv`; same periodicity engine applied per process+domain â†’ `dns_beacon_candidates.csv`; verdict signals (high=floor 3, medium=floor 2), report section, domains+resolved IPs in IOC block, SIEM kind `dns_beacon`
- **`-Mode Tune`** (new mode + menu item 6): shows top-hit Sigma rules from the newest case, exclude (`exclude_rules.txt`) or demote (`level_tuning.txt`) â€” hayabusa-native formats that travel with Deploy `-PushTools`
- **LOLDrivers hash check** (module 8.10): all drivers SHA256-hashed and cross-checked against keyless LOLDrivers datasets (`tools\loldrivers\`, bundled) â†’ `loldrivers_hits.csv`; malicious driver = verdict signal floor 2; Setup catalog entry (raw GitHub download); report "Driver check" section; SIEM kind `loldriver`
- **hayabusa 4.1 wins**: `extract-base64` over exported evtx â†’ `ps_decoded_commands.csv` (decoded attacker PowerShell commands, report section); `logon-summary` now aggregates RDP sessions (4778/4779/1149/25); `sort-csv` dedupe applied to the supertimeline and the fleet Analyze timeline (overlapping/backup evtx no longer double-count)
- Fixed: `Import-CaseCsv` was missing from the worker function whitelist â€” module 8.7's browser IOC cross-check silently did nothing in parallel (Phase B) runs
- Fixed: driver `PathName` normalization handles both `\??\` and `\\??\` NT path prefixes

## v2.13
- **Security posture audit** (module 8.9): LSA Protection, NTLM level, SMBv1, RDP+NLA, PowerShell script-block logging, UAC, Defender exclusions/real-time/service, BitLocker, WinRM TrustedHosts â†’ `posture.csv`; BAD findings become hardening actions in the report recommendations
- **ShellBags** (module 8.8): folder-browsing history via SBECmd â†’ `shellbags.csv` (attacker folder traversal incl. deleted/USB locations)
- **Browser parse** (module 8.7): SQLECmd on raw-copied Chrome/Edge DBs â†’ `browser_history.csv` / `browser_downloads.csv` / `browser_searches.csv` + **IOC domain cross-check** â†’ `ioc_hits_browser.csv` (verdict signal floor 2)
- **USN ransomware extensions** (module 5.5): suspicious new extensions (`.locked`, `.enc`, `.crypt*`, â€¦) during mass-modification bursts enrich the Impact signal
- **Multi-drive NTFS forensics** (module 5.5): $MFT + USN now parsed on every fixed NTFS volume (Drive column added)
- **Memory quick-pass** (module 7.1): volatility malfind â†’ `memory_malfind.csv` (verdict signal floor 2) + netscan on hits
- Tools bundled: SBECmd, SQLECmd (.NET 9 required for SQLECmd â€” degrades gracefully); new SIEM kinds `malfind`, `browser_ioc`

## v2.12
- Report completeness: **evidence index** â€” every CSV with row counts + "what to look for" guidance + pointers to supertimeline/SIEM/verdict/layer files
- Host snapshot section: Defender state + detection history, stored credentials, outbound RDP targets, BITS jobs
- **MITRE ATT&CK Navigator layer export** (`attack_layer.json`, per case; `attack_layer_fleet.json` in Analyze mode) + fleet ATT&CK roll-up table in `fleet_report.html`
- SIEM export: new record kinds `beacon`, `mass_modification`, `verdict`; export now runs after the verdict is computed
- Codified test suite (`tests/run-tests.ps1`), GitHub Actions CI, CHANGELOG, AGENTS.md

## v2.11
- ASEP persistence deep sweep (module 2.6): IFEO debuggers (incl. sticky-keys), AppInit_DLLs, Winlogon Shell/Userinit/Notify, HKCU COM hijack suspects, netsh helpers, LSA packages, StartupApproved stamps â†’ `asep_sweep.csv` + verdict signal (floor 2)
- Certificate store inventory (T1553): LocalMachine/CurrentUser Root + CA + TrustedPublisher, recent/self-signed flags â†’ `certificates.csv`
- Firewall profiles (`firewall_profiles.csv`) + `pfirewall.log` copy to `raw\firewall\`
- Browser artifacts raw save: Chrome/Edge History/Downloads/Preferences/Bookmarks per profile, `esentutl /vss` fallback â†’ `raw\browser\` + `browser_files.csv`
- Report: uncommon-persistence table (with Target column), recent self-signed cert table; coverage sources for ASEP/browser

## v2.10
- NTFS forensics (module 5.5): live `$MFT` parse via MFTECmd (filtered executable/user-path/recent inventory â†’ `mft_recent.csv`), USN journal write-burst detection (ransomware-style mass modification â†’ `usn_write_bursts.csv`, verdict signal floor 3)
- Prefetch parsing via PECmd â†’ `prefetch_parsed.csv` (run counts + times)
- LNK + Jump Lists: raw save + LECmd/JLECmd parse (modules 8.5)
- Setup catalog: MFTECmd/PECmd/LECmd/JLECmd (direct URLs) + `Unblock-File` after extraction; tools bundled in repo
- Report: "File-system evidence" section (USN windows, most-run prefetch, MFT user-path executables); coverage sources USN/MFT

## v2.9
- C2 beaconing detection (module 4.8): periodicity/jitter/regularity on Sysmon network events â†’ `beacon_candidates.csv`; verdict signals (high=floor 3, medium=floor 2); report section + beacon IPs in IOC block
- PowerShell < 5.0 fail-fast gate with remote-collection guidance
- Deploy wizard advanced options (Full depth, log window via new `-LogHours` passthrough, host parallelism)

## v2.8
- Fleet verdict inheritance: per-host verdicts from `verdict.json` in Analyze mode â€” verdict chips, worst-first host matrix, ATTENTION FIRST list, `fleet_hosts.csv`

## v2.7
- Report v2: verdict banner + confidence bar + signals + caveats, coverage table, MITRE ATT&CK grid (tactic chips + technique table), defanged copy-ready IOC block, findings by tactic, YARA section, logon analysis, persistence inventory, recommendations

## v2.6
- Compromise verdict engine: 5-level scale, signal floors, coverage-weighted confidence, caveats â†’ `verdict.json` + owner-screen RESULT line

## v2.5
- Role gate + 6-entry task menu, deploy/analyze/setup wizards, config memory (`ophira.config.txt`)
- YARA module (4.7) with bundled `ophira-pack.yar`, hayabusa verbose profile (ATT&CK tags)

## v2.4
- Phased parallel collection (volatile â†’ parallel categories â†’ heavy analytics), `-Sequential`, worker runspaces with rehydrated functions
- hayabusa time-boxing (`--time-offset` + eid-filter), `ModuleTimings` telemetry in `case.json`, parallel zip extraction in Analyze

## v2.3
- Delta collection (new findings vs previous run), fleet baselining proposals, SIEM export (`siem_export.ndjson`), WinRM PushBin (push tools, run, remove)

## v2.2
- Rebrand to Ophira, owner experience (SimpleUI), context modules (attacker activity, user hives), parallel fleet deploy

## v2.1
- hayabusa v4 compat, chainsaw execution history, unified HTML report

## v2.0
- Single-script consolidation with `-Mode` dispatch

## v1.2
- IR-Triage: agentless Windows IR triage collector
