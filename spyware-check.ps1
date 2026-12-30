# Spyware check. Run it in PowerShell opened as administrator:  Get-Clipboard -Raw | iex
# It only reads. It deletes nothing, changes no setting and sends nothing. Results are saved in Downloads\winrd-evidence.
& {
$ErrorActionPreference = 'Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'STOP: open PowerShell as administrator, then run this again.' -ForegroundColor Red; return }
$out = Join-Path $env:USERPROFILE 'Downloads\winrd-evidence'
New-Item -ItemType Directory -Path $out -Force | Out-Null
$report = Join-Path $out "spyware-check-$(Get-Date -Format yyyyMMdd-HHmmss).txt"
$since = [datetime]'2026-12-20'
$screen = New-Object System.Collections.ArrayList
$flags = New-Object System.Collections.ArrayList
$cache = @{}
try { $w = [math]::Max(80, [Console]::WindowWidth - 2); $h = [math]::Max(20, [Console]::WindowHeight - 4) } catch { $w = 110; $h = 28 }
Set-Content $report -Encoding UTF8 "SPYWARE CHECK $(Get-Date -Format o)"
function Stamp($d) { if ($d) { ([datetime]$d).ToString('MM-dd HH:mm:ss') } else { '-' } }
function Section($name, [scriptblock]$body, [int]$Max = 16) {
  Write-Host "  reading: $name"
  try { $t = @((& $body | Out-String -Width 500) -split "`r?`n" | ForEach-Object { $_.TrimEnd() } | Where-Object { $_ }); if (-not $t.Count) { $t = @('(nothing found)') } }
  catch { if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound') { $t = @('(no matching events)') } else { $t = @("COULD NOT CHECK: $($_.Exception.Message -replace '\s+', ' ')") } }
  Add-Content $report -Encoding UTF8 (@('', "=== $name ===") + $t)
  $n = ($name -split '\.')[0]
  $t | Where-Object { $_ -match '^(!!|COULD NOT)' } | ForEach-Object { [void]$flags.Add("[$n] $_") }
  [void]$screen.Add("=== $name ===")
  $t = @($t | Where-Object { $_ -like '!!*' }) + @($t | Where-Object { $_ -notlike '!!*' })
  $t | Select-Object -First $Max | ForEach-Object { if ($_.Length -gt $w * 2) { [void]$screen.Add($_.Substring(0, $w * 2 - 3) + '...') } else { [void]$screen.Add($_) } }
  if ($t.Count -gt $Max) { [void]$screen.Add("... $($t.Count - $Max) more lines in the saved file") }
}
function Show-Pages {
  $pages = @(); $cur = @(); $used = 0
  foreach ($l in $screen) { $need = [math]::Max(1, [math]::Ceiling($l.Length / $w)); if ($used + $need -gt $h -and $cur.Count) { $pages += ,$cur; $cur = @(); $used = 0 }; $cur += $l; $used += $need }
  if ($cur.Count) { $pages += ,$cur }
  for ($i = 0; $i -lt $pages.Count; $i++) {
    try { Clear-Host } catch {}
    Write-Host "PAGE $($i + 1) of $($pages.Count)" -ForegroundColor Yellow
    foreach ($l in $pages[$i]) { if ($l -like '===*') { Write-Host $l -ForegroundColor Cyan } elseif ($l -match '^(\[\d+\] )?!!') { Write-Host $l -ForegroundColor Red } else { Write-Host $l } }
    [void](Read-Host 'Take a photo, then press Enter')
  }
  $screen.Clear()
}
function Get-FilePath($cmd) {
  if (-not $cmd) { return $null }
  $p = [Environment]::ExpandEnvironmentVariables([string]$cmd).Trim() -replace '^\\\?\?\\', '' -replace '^(?i)\\?SystemRoot\\', "$env:SystemRoot\" -replace '^(?i)system32\\', "$env:SystemRoot\System32\"
  if ($p -match '^"([^"]+)"') { $p = $matches[1] } elseif ($p -match '^(?i)(.+?\.(exe|dll|sys|com|scr|bat|cmd|ps1|vbs|js))(\s|,|$)') { $p = $matches[1] }
  if ($p -notmatch '[\\/]') { $c = Get-Command $p -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1; if ($c) { $p = $c.Source } }
  $p
}
# MS = signed by Microsoft. ok = signed by a company. !! = unsigned or self-signed. ?? = could not tell.
function Rate($path) {
  if (-not $path) { return '?? no path' }
  if ($cache.ContainsKey($path)) { return $cache[$path] }
  $r = '?? file not readable'
  try {
    if (Test-Path -LiteralPath $path) {
      $s = Get-AuthenticodeSignature -LiteralPath $path; $c = $s.SignerCertificate
      if ($path -match 'WinRD') { $r = '!! WINRD' }
      elseif (-not $c) { $r = '!! UNSIGNED' }
      elseif ($c.Subject -eq $c.Issuer) { $r = '!! SELF-SIGNED ' + $c.Subject }
      elseif ($s.Status -ne 'Valid') { $r = "!! BAD SIGNATURE ($($s.Status))" }
      elseif ($c.Subject -match 'O=Microsoft') { $r = 'MS' }
      else { $r = 'ok ' + ([regex]::Match($c.Subject, '(?:O|CN)="?([^,"]+)').Groups[1].Value) }
    }
  } catch {}
  $cache[$path] = $r; $r
}
function Put($rate, $text) { if ($rate -ne 'MS') { "$rate | $text" } }
$hives = @('HKEY_LOCAL_MACHINE') + @(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '_Classes$' } | ForEach-Object Name)

Section '1. IS WINRD STILL OFF' {
  $p = @(Get-Process | Where-Object { $_.Name -match 'winrd|sunshine' }); if ($p.Count) { "!! WINRD IS RUNNING AGAIN: $($p.Name -join ', ')" } else { 'Not running' }
  Get-Service | Where-Object { $_.Name -match 'winrd|sunshine' } | ForEach-Object { "$($_.Name) $($_.Status) $($_.StartType)" }
}
Section '2. HIDDEN COMMAND SESSIONS: START, END, COMMANDS' -Max 30 {
  $log = @(Get-WinEvent -FilterHashtable @{LogName='Windows PowerShell';Id=400,403,800;StartTime=$since} | Where-Object { $_.Message -match 'HostApplication=[^\r\n]*-NoLogo[^\r\n]*-NoExit' } | Sort-Object TimeCreated)
  foreach ($e in $log) {
    if ($e.Id -eq 400) { "$(Stamp $e.TimeCreated) SESSION START" } elseif ($e.Id -eq 403) { "$(Stamp $e.TimeCreated) SESSION END" }
    else { "$(Stamp $e.TimeCreated) COMMAND " + ("$($e.Properties[0].Value)" -replace '\s+', ' ') }
  }
  $starts = @($log | Where-Object { $_.Id -eq 400 })
  $sb = @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational';Id=4104;StartTime=$since} -ErrorAction SilentlyContinue)
  foreach ($s in $starts) { $sb | Where-Object { $_.TimeCreated -ge $s.TimeCreated.AddSeconds(-5) -and $_.TimeCreated -le $s.TimeCreated.AddMinutes(10) } | Select-Object -First 6 | ForEach-Object { "$(Stamp $_.TimeCreated) SCRIPT NEAR SESSION " + ("$($_.Properties[2].Value)" -replace '\s+', ' ') } }
}
Section '3. PROGRAMS CONNECTED TO THE INTERNET NOW' -Max 26 {
  $c = @(Get-NetTCPConnection -State Established, SynSent -ErrorAction SilentlyContinue | Where-Object { $_.RemoteAddress -notmatch '^(127\.|::1|0\.0)' })
  if (-not $c.Count) { 'No connection (is the Wi-Fi off?)' }
  $c | Group-Object OwningProcess | ForEach-Object { $q = Get-Process -Id $_.Name -ErrorAction SilentlyContinue; $rem = @($_.Group | ForEach-Object { "$($_.RemoteAddress):$($_.RemotePort)" } | Select-Object -Unique -First 4) -join ' '; if ($q.Path) { $x = Rate $q.Path } else { $x = '?? system process' }; "$x | $($q.Name) -> $rem" }
}
Section '4. DATA SENT AND RECEIVED PER PROGRAM SINCE DEC 20' -Max 30 {
  Add-Type -AssemblyName System.Runtime.WindowsRuntime
  [void][Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType = WindowsRuntime]
  [void][Windows.Networking.Connectivity.AttributedNetworkUsage, Windows.Networking.Connectivity, ContentType = WindowsRuntime]
  $as = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' } | Select-Object -First 1
  $as = $as.MakeGenericMethod([System.Collections.Generic.IReadOnlyList[Windows.Networking.Connectivity.AttributedNetworkUsage]])
  $st = New-Object Windows.Networking.Connectivity.NetworkUsageStates; $sum = @{}
  foreach ($p in [Windows.Networking.Connectivity.NetworkInformation]::GetConnectionProfiles()) {
    $k = $as.Invoke($null, @($p.GetAttributedNetworkUsageAsync([DateTimeOffset]$since, [DateTimeOffset]::Now, $st)))
    if ($k.Wait(20000)) { foreach ($r in $k.Result) { $id = "$($r.AttributionId)"; if (-not $id) { $id = "$($r.AttributionName)" }; if (-not $id) { $id = '(no name)' }; if (-not $sum[$id]) { $sum[$id] = @(0.0, 0.0) }; $sum[$id][0] += $r.BytesSent; $sum[$id][1] += $r.BytesReceived } }
  }
  $sum.GetEnumerator() | Sort-Object { $_.Value[0] } -Descending | ForEach-Object { 'sent {0,8:N2} MB  received {1,9:N2} MB  {2}' -f ($_.Value[0] / 1MB), ($_.Value[1] / 1MB), ($_.Key -replace '(?i)\\device\\harddiskvolume\d+', '') }
}
Section '5. PROGRAMS WAITING FOR INCOMING CONNECTIONS (Microsoft ones hidden)' {
  Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -notmatch '^(127\.|::1)' } | Group-Object OwningProcess | ForEach-Object { $q = Get-Process -Id $_.Name -ErrorAction SilentlyContinue; if ($q.Path) { Put (Rate $q.Path) "$($q.Name) ports $(@($_.Group.LocalPort | Select-Object -Unique) -join ',')" } }
}
Section '6. RUNNING PROGRAMS NOT SIGNED BY MICROSOFT' -Max 30 { Get-Process | Where-Object Path | Group-Object Path | ForEach-Object { Put (Rate $_.Name) $_.Name } | Sort-Object }
Section '7. STARTS WITH WINDOWS: RUN KEYS, STARTUP FOLDERS' {
  foreach ($x in $hives) { foreach ($k in 'SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run') {
    $i = Get-Item "Registry::$x\$k" -ErrorAction SilentlyContinue; if ($i) { foreach ($n in $i.GetValueNames()) { $v = $i.GetValue($n); "$(Rate (Get-FilePath $v)) | $n = $v" } } } }
  Get-ChildItem 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup', 'C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object { "!! STARTUP FOLDER | $($_.FullName)" }
}
Section '8. SERVICES AND DRIVERS NOT SIGNED BY MICROSOFT' -Max 34 {
  Get-CimInstance Win32_Service | ForEach-Object { Put (Rate (Get-FilePath $_.PathName)) "SERVICE $($_.Name) [$($_.State)] $($_.PathName)" }
  Get-ChildItem HKLM:\SYSTEM\CurrentControlSet\Services | ForEach-Object { $d = Get-ItemProperty "$($_.PSPath)\Parameters" -Name ServiceDll -ErrorAction SilentlyContinue; if ($d) { Put (Rate (Get-FilePath $d.ServiceDll)) "SERVICE DLL $($_.PSChildName) $($d.ServiceDll)" } }
  Get-CimInstance Win32_SystemDriver | Where-Object { $_.State -eq 'Running' } | ForEach-Object { $x = Rate (Get-FilePath $_.PathName); if ($x -notlike 'ok *') { Put $x "DRIVER $($_.Name) $($_.PathName)" } }
}
Section '9. SCHEDULED TASKS WORTH A LOOK' -Max 24 {
  Get-ScheduledTask | ForEach-Object { $t = $_; foreach ($a in $t.Actions) { if ($a.Execute) { $x = Rate (Get-FilePath $a.Execute); $line = "$($t.TaskPath)$($t.TaskName) [$($t.State)] $($a.Execute) $($a.Arguments)"
    if ($x -ne 'MS') { "$x | $line" } elseif ($a.Execute -match '(?i)powershell|pwsh|wscript|cscript|mshta|bitsadmin|curl|regsvr32' -or ($a.Execute -match '(?i)cmd|rundll32' -and $t.TaskPath -notlike '\Microsoft\*')) { "SCRIPT TASK | $line" } } } }
}
Section '10. HIDDEN HOOKS USED BY SPYWARE' -Max 24 {
  $wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
  if ($wl.Shell -ne 'explorer.exe') { "!! Winlogon shell: $($wl.Shell)" }; if ($wl.Userinit -notmatch '^(?i)C:\\Windows\\system32\\userinit\.exe,?$') { "!! Winlogon userinit: $($wl.Userinit)" }
  $ai = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'; if ($ai.AppInit_DLLs) { "!! AppInit DLLs: $($ai.AppInit_DLLs)" }
  Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' | ForEach-Object { $d = $_.GetValue('Debugger'); if ($d) { "!! Hijacked program $($_.PSChildName): $d" } }
  foreach ($c in @(@('Keyboard', '{4d36e96b-e325-11ce-bfc1-08002be10318}', 'kbdclass'), @('Mouse', '{4d36e96f-e325-11ce-bfc1-08002be10318}', 'mouclass'))) { $u = @((Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Class\$($c[1])" -Name UpperFilters -ErrorAction SilentlyContinue).UpperFilters); $ex = @($u | Where-Object { $_ -and $_ -ne $c[2] }); if ($ex.Count) { "!! Extra $($c[0]) filter (possible keylogger): $($ex -join ',')" } else { "$($c[0]) driver chain is standard" } }
  foreach ($cl in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') { Get-CimInstance -Namespace root\subscription -ClassName $cl -ErrorAction SilentlyContinue | ForEach-Object { "!! WMI trigger $($_.Name): $($_.CommandLineTemplate) $($_.ScriptText)" } }
  $lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; "Password filters: $($lsa.'Notification Packages' -join ',') | Login packages: $($lsa.'Security Packages' -join ',')"
  Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers' | ForEach-Object { $d = (Get-ItemProperty "Registry::HKEY_CLASSES_ROOT\CLSID\$($_.PSChildName)\InprocServer32" -ErrorAction SilentlyContinue).'(default)'; if ($d) { Put (Rate (Get-FilePath $d)) "LOGIN SCREEN MODULE $d" } }
}
Section '11. TRAFFIC REDIRECTION: PROXY, DNS, HOSTS, CERTIFICATES' -Max 26 {
  foreach ($x in $hives) { $i = Get-ItemProperty "Registry::$x\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue; if ($i.ProxyEnable -eq 1) { "!! PROXY ON: $($i.ProxyServer)" }; if ($i.AutoConfigURL) { "!! PROXY SCRIPT: $($i.AutoConfigURL)" } }
  Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } | ForEach-Object { "DNS $($_.InterfaceAlias): $($_.ServerAddresses -join ', ')" }
  Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" | Where-Object { $_ -match '^\s*[0-9a-fA-F:.]+\s' } | ForEach-Object { "!! HOSTS FILE: $_" }
  $au = @(Get-ChildItem Cert:\LocalMachine\AuthRoot | ForEach-Object Thumbprint)
  foreach ($s in 'Cert:\LocalMachine\Root', 'Cert:\CurrentUser\Root') { Get-ChildItem $s | Where-Object { $_.Thumbprint -notin $au -and $_.Subject -notmatch 'Microsoft|VeriSign|Thawte|Symantec|DigiCert' } | Sort-Object Thumbprint -Unique | ForEach-Object { if ($_.HasPrivateKey -or $_.NotBefore -gt [datetime]'2026-01-01') { $m = '!! ' } else { $m = '' }; "$($m)TRUSTED CERTIFICATE $($_.Subject) from $($_.NotBefore.ToString('yyyy-MM-dd'))" } }
}
Section '12. ANTIVIRUS AND NOTIFICATION TAMPERING' {
  $s = Get-MpComputerStatus; "Real-time $($s.RealTimeProtectionEnabled) | tamper protection $($s.IsTamperProtected) | definitions $(Stamp $s.AntivirusSignatureLastUpdated)"
  $m = Get-MpPreference; @($m.ExclusionPath) + @($m.ExclusionProcess) + @($m.ExclusionExtension) + @($m.ExclusionIpAddress) | Where-Object { $_ -and $_ -notmatch 'winrd|sunshine' } | ForEach-Object { "!! Ignored by Defender (not WinRD): $_" }
  foreach ($n in 'DisableRealtimeMonitoring', 'DisableBehaviorMonitoring', 'DisableIOAVProtection', 'DisableScriptScanning') { if ($m.$n) { "!! Defender setting on: $n" } }
  $t = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\PushNotifications' -ErrorAction SilentlyContinue; if ($t.NoToastApplicationNotification -eq 1) { '!! Notifications are switched off by policy (WinRD does this)' }
  Get-MpThreatDetection | ForEach-Object { "!! DEFENDER DETECTION $(Stamp $_.InitialDetectionTime) $($_.Resources -join ' ')" }
}
Section '13. FIREWALL OPENINGS FOR NON-MICROSOFT PROGRAMS' -Max 14 {
  Get-NetFirewallApplicationFilter -PolicyStore ActiveStore | Where-Object { $_.Program -and $_.Program -notmatch '^(Any|System)$' } | Group-Object Program | ForEach-Object { $x = Rate (Get-FilePath $_.Name); if ($x -ne 'MS') { $r = @($_.Group | ForEach-Object { $_ | Get-NetFirewallRule -ErrorAction SilentlyContinue } | Where-Object { $_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' }); if ($r.Count) { "$x | $($_.Name)" } } }
}
Section '14. ACCOUNTS AND REMOTE ACCESS' -Max 20 {
  Get-LocalUser | Where-Object Enabled | ForEach-Object { "ACCOUNT $($_.Name) last login $(Stamp $_.LastLogon)" }
  Get-LocalGroupMember -SID S-1-5-32-544 -ErrorAction SilentlyContinue | ForEach-Object { "ADMINISTRATOR $($_.Name)" }
  if ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections -eq 0) { '!! Windows Remote Desktop is ON' } else { 'Windows Remote Desktop is off' }
  Get-Service | Where-Object { $_.Name -match '(?i)^(sshd|WinRM|rpcnet|rpcnetp|CtesHostSvc|Tailscale|ZeroTier.*)$|anydesk|teamviewer|rustdesk|screenconnect|splashtop|atera|meshagent|ngrok|vnc|dwservice|supremo|ultraviewer' -and $_.Status -eq 'Running' } | ForEach-Object { "!! REMOTE OR TRACKING SERVICE RUNNING: $($_.Name) $($_.DisplayName)" }
  $ds = @(& dsregcmd.exe /status | Where-Object { $_ -match 'AzureAdJoined|DomainJoined|EnterpriseJoined|TenantName' }); $ds | ForEach-Object { if ($_ -match ':\s*YES') { "!! STILL MANAGED BY A COMPANY: $($_.Trim())" } else { $_.Trim() } }
  Get-ChildItem HKLM:\SOFTWARE\Microsoft\Enrollments -ErrorAction SilentlyContinue | ForEach-Object { $u = $_.GetValue('DiscoveryServiceFullURL'); if ($u) { "!! COMPANY DEVICE MANAGEMENT: $u" } }
}
Section '15. BROWSER EXTENSIONS' -Max 26 {
  foreach ($b in @(@('Chrome', 'Google\Chrome'), @('Edge', 'Microsoft\Edge'))) {
    Get-ChildItem "C:\Users\*\AppData\Local\$($b[1])\User Data\*\Extensions\*\*\manifest.json" -ErrorAction SilentlyContinue | ForEach-Object { $j = Get-Content $_.FullName -Raw -Encoding UTF8 | ConvertFrom-Json; $n = $j.name; if ($n -like '__MSG_*') { $key = $n -replace '__MSG_|__', ''; $lf = Join-Path $_.DirectoryName "_locales\$($j.default_locale)\messages.json"; try { $n = (Get-Content $lf -Raw -Encoding UTF8 | ConvertFrom-Json).$key.message } catch {} }; "$($b[0]) | $n | $($_.Directory.Parent.Name) | added $(Stamp $_.Directory.Parent.CreationTime)" }
    foreach ($r in 'HKLM:\SOFTWARE\Policies\', 'HKCU:\SOFTWARE\Policies\') { $i = Get-Item "$r$($b[1])\ExtensionInstallForcelist" -ErrorAction SilentlyContinue; if ($i) { $i.GetValueNames() | ForEach-Object { "!! $($b[0]) EXTENSION FORCED BY POLICY: $($i.GetValue($_))" } } } }
  Get-ChildItem 'C:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\extensions.json' -ErrorAction SilentlyContinue | ForEach-Object { (Get-Content $_.FullName -Raw -Encoding UTF8 | ConvertFrom-Json).addons | Where-Object { $_.location -notmatch 'builtin|system' } | ForEach-Object { "Firefox | $($_.defaultLocale.name) | $($_.id)" } }
}
Section '16. INSTALLED PROGRAMS' -Max 40 {
  $keys = @('Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') + @($hives | ForEach-Object { "Registry::$_\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*" })
  Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -or $_.UninstallString } | Sort-Object DisplayName -Unique | ForEach-Object { if ($_.DisplayName) { "$($_.DisplayName) | $($_.Publisher) | $($_.InstallDate)" } else { "(no name) $($_.PSChildName) | $($_.UninstallString)" } }
}
Section '17. UNSIGNED PROGRAMS HIDING IN USER AND DATA FOLDERS' -Max 26 {
  $dirs = 'C:\ProgramData', 'C:\Users', 'C:\Windows\Temp', 'C:\PerfLogs'
  Get-ChildItem $dirs -Recurse -Force -File -Include *.exe, *.scr, *.com -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch '\\WindowsApps\\' } | ForEach-Object { $x = Rate $_.FullName; if ($x -like '!!*') { "$x | $(Stamp $_.CreationTime) $($_.FullName)" } }
  Get-ChildItem $dirs -Recurse -Force -File -Include *.vbs, *.hta, *.jse, *.wsf, *.bat, *.cmd, *.ps1 -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch 'pc-check|winrd|START-PC|node_modules' } | ForEach-Object { "SCRIPT FILE | $(Stamp $_.CreationTime) $($_.FullName)" }
}

$rest = @($screen); $screen.Clear()
[void]$screen.Add("=== SUMMARY: $($flags.Count) LINES TO REVIEW (a red line is not proof of spyware) ===")
$flags | Select-Object -First 40 | ForEach-Object { if ($_.Length -gt $w * 2) { [void]$screen.Add($_.Substring(0, $w * 2 - 3) + '...') } else { [void]$screen.Add($_) } }
$rest | ForEach-Object { [void]$screen.Add($_) }
Show-Pages

Write-Host 'Last step: antivirus scan. It includes the folders WinRD told Defender to ignore, and removes nothing.' -ForegroundColor Yellow
Write-Host 'It can take a long time. Keep the charger plugged in.' -ForegroundColor Yellow
if ((Read-Host 'Type Y then Enter to scan, or N to stop here') -match '^[yo]') {
  $mp = Get-ChildItem 'C:\ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1 -ExpandProperty FullName
  if (-not $mp) { $mp = 'C:\Program Files\Windows Defender\MpCmdRun.exe' }
  Section 'ANTIVIRUS SCAN' -Max 60 {
    foreach ($d in 'C:\Program Files\WinRD Host', 'C:\ProgramData', 'C:\Users', 'C:\Program Files', 'C:\Program Files (x86)', 'C:\Windows\Temp', 'C:\Windows\System32') {
      Write-Host "    scanning $d (started $(Get-Date -Format HH:mm))"
      $o = @(& $mp -Scan -ScanType 3 -File $d -DisableRemediation 2>&1 | ForEach-Object { "$_".Trim() } | Where-Object { $_ }); $code = $LASTEXITCODE
      if ($code -eq 0) { "clean | $d" } else { "!! code $code | $d"; $o | Where-Object { $_ -match '(?i)threat|menace|file|fichier|error|erreur|0x' } | Select-Object -First 12 }
    }
  }
  Show-Pages
}
Write-Host "Finished. Saved in $out. Turn the Wi-Fi off on this PC now." -ForegroundColor Green
}
