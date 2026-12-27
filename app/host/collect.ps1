# Read-only snapshot of this Windows computer for the agent team's host check.
# It changes nothing: it only reads settings, lists, connections and file signatures, and prints or saves them as JSON.
param([string]$Out = "")
$ErrorActionPreference = "SilentlyContinue"
$ProgressPreference = "SilentlyContinue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$sigCache = @{}
function Sig($p) {
  if (-not $p -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { return "missing" }
  if (-not $sigCache.ContainsKey($p)) {
    $s = Get-AuthenticodeSignature -LiteralPath $p
    $sigCache[$p] = if ($s.Status -eq "Valid") { "signed" } else { "unsigned" }
  }
  return $sigCache[$p]
}
function ExeOf($cmd) {
  if (-not $cmd) { return "" }
  $c = [Environment]::ExpandEnvironmentVariables([string]$cmd).Trim()
  if ($c -match '^"([^"]+)"') { return $Matches[1] }
  if ($c -match '^(.+?\.(exe|dll|bat|cmd|ps1|vbs|js|scr))(\s|,|$)') { return $Matches[1] }
  return ($c -split '\s+')[0]
}
function Row($kind, $name, $cmd) { $p = ExeOf $cmd; [pscustomobject]@{ kind = $kind; name = "$name"; command = "$cmd"; path = $p; signed = (Sig $p) } }

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

$autoruns = @()
$runKeys = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run", "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
  "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
  "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
foreach ($k in $runKeys) {
  $item = Get-Item -LiteralPath $k
  foreach ($n in $item.Property) { $autoruns += Row "run" "$k\$n" $item.GetValue($n) }
}
$wl = Get-ItemProperty "HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
$autoruns += Row "winlogon" "Shell" $wl.Shell
$autoruns += Row "winlogon" "Userinit" ($wl.Userinit -replace ',\s*$', '')
foreach ($k in Get-ChildItem "HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options") {
  $d = $k.GetValue("Debugger"); if ($d) { $autoruns += Row "ifeo" $k.PSChildName $d }
}
$app = (Get-ItemProperty "HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Windows").AppInit_DLLs
if ($app) { $autoruns += Row "appinit" "AppInit_DLLs" $app }
$shell = New-Object -ComObject WScript.Shell
foreach ($dir in [Environment]::GetFolderPath("Startup"), [Environment]::GetFolderPath("CommonStartup")) {
  foreach ($f in Get-ChildItem -LiteralPath $dir -File | Where-Object Name -ne "desktop.ini") {
    $target = if ($f.Extension -eq ".lnk") { $l = $shell.CreateShortcut($f.FullName); '"' + $l.TargetPath + '" ' + $l.Arguments } else { '"' + $f.FullName + '"' }
    $autoruns += Row "startup" $f.Name $target
  }
}
foreach ($t in Get-ScheduledTask | Where-Object State -ne "Disabled") {
  foreach ($a in $t.Actions) { if ($a.Execute) { $autoruns += Row "task" ($t.TaskPath + $t.TaskName) ('"' + $a.Execute.Trim('"') + '" ' + $a.Arguments) } }
}
foreach ($s in Get-CimInstance Win32_Service | Where-Object StartMode -eq "Auto") { $autoruns += Row "service" $s.Name $s.PathName }
foreach ($c in Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer) { $autoruns += Row "wmi" $c.Name $c.CommandLineTemplate }
foreach ($c in Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer) { $autoruns += [pscustomobject]@{ kind = "wmi"; name = "$($c.Name)"; command = "$($c.ScriptText)"; path = ""; signed = "missing" } }

$procs = @{}
$processes = foreach ($p in Get-CimInstance Win32_Process) {
  $procs[[int]$p.ProcessId] = $p
  [pscustomobject]@{ pid = [int]$p.ProcessId; name = "$($p.Name)"; path = "$($p.ExecutablePath)"; command = "$($p.CommandLine)"; parent = "$($procs[[int]$p.ParentProcessId].Name)"; signed = $(if ($p.ExecutablePath) { Sig $p.ExecutablePath } else { "unknown" }) }
}
function Conn($c, $state) {
  $p = $procs[[int]$c.OwningProcess]
  [pscustomobject]@{ state = $state; lport = [int]$c.LocalPort; local = "$($c.LocalAddress)"; remote = "$($c.RemoteAddress)"; rport = [int]$c.RemotePort
    process = "$($p.Name)"; path = "$($p.ExecutablePath)"; signed = $(if ($p.ExecutablePath) { Sig $p.ExecutablePath } else { "unknown" }) }
}
$connections = @(Get-NetTCPConnection -State Established, Listen | ForEach-Object { Conn $_ "$($_.State)" })

# the same outside address again and again over about a minute (a hint of beaconing, not proof)
$seen = @{}
for ($i = 0; $i -lt 6; $i++) {
  $now = @{}
  foreach ($c in Get-NetTCPConnection -State Established, SynSent, TimeWait) {
    if ($c.RemoteAddress -match '^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|::1|fe80|0\.0\.0\.0)') { continue }
    $k = "$($c.RemoteAddress):$($c.RemotePort)"
    if (-not $now.ContainsKey($k)) { $now[$k] = @{ port = "$($c.LocalPort)"; pid = [int]$c.OwningProcess } }
  }
  foreach ($k in $now.Keys) {
    if (-not $seen.ContainsKey($k)) { $seen[$k] = @{ samples = 0; ports = @{}; pid = 0 } }
    $seen[$k].samples++; $seen[$k].ports[$now[$k].port] = 1
    if ($now[$k].pid) { $seen[$k].pid = $now[$k].pid }
  }
  if ($i -lt 5) { Start-Sleep -Seconds 12 }
}
$repeats = foreach ($k in $seen.Keys) {
  $p = $procs[$seen[$k].pid]
  [pscustomobject]@{ remote = $k; samples = $seen[$k].samples; reconnects = $seen[$k].ports.Count; process = "$($p.Name)"; path = "$($p.ExecutablePath)"; signed = $(if ($p.ExecutablePath) { Sig $p.ExecutablePath } else { "unknown" }) }
}

$system = @()
function Fact($key, $value) { $script:system += [pscustomobject]@{ key = $key; value = "$value" } }
$mp = Get-MpComputerStatus
if ($mp) { Fact "defender.realtime" $mp.RealTimeProtectionEnabled; Fact "defender.signature_age_days" $mp.AntivirusSignatureAge }
if ($admin) { $pref = Get-MpPreference; foreach ($x in @($pref.ExclusionPath) + @($pref.ExclusionProcess) + @($pref.ExclusionExtension)) { if ($x) { Fact "defender.exclusion" $x } } }
foreach ($f in Get-NetFirewallProfile) { Fact "firewall.$($f.Name)" $f.Enabled }
Fact "rdp.enabled" ((Get-ItemProperty "HKLM:\System\CurrentControlSet\Control\Terminal Server").fDenyTSConnections -eq 0)
$inet = Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
if ($inet.ProxyEnable -eq 1) { Fact "proxy.user" $inet.ProxyServer }
if ($inet.AutoConfigURL) { Fact "proxy.pac" $inet.AutoConfigURL }
$winhttp = (netsh winhttp show proxy) -join " "
Fact "proxy.winhttp" $winhttp
foreach ($d in (Get-DnsClientServerAddress -AddressFamily IPv4).ServerAddresses | Sort-Object -Unique) { Fact "dns.server" $d }
foreach ($line in Get-Content "$env:SystemRoot\System32\drivers\etc\hosts") { $l = $line.Trim(); if ($l -and -not $l.StartsWith("#")) { Fact "hosts.entry" $l } }
foreach ($line in netsh interface portproxy show all) { if ($line -match '^\s*[\d\.\*]+\s+\d+\s+\S+\s+\d+') { Fact "portproxy" $line.Trim() } }
foreach ($r in Get-NetRoute -PolicyStore PersistentStore -AddressFamily IPv4) { Fact "route.persistent" "$($r.DestinationPrefix) -> $($r.NextHop)" }
foreach ($m in Get-LocalGroupMember -SID "S-1-5-32-544") { Fact "admin.member" $m.Name }
foreach ($u in Get-LocalUser | Where-Object Enabled) { Fact "user.enabled" $u.Name }
foreach ($pf in $PROFILE.AllUsersAllHosts, $PROFILE.AllUsersCurrentHost, $PROFILE.CurrentUserAllHosts, $PROFILE.CurrentUserCurrentHost) { if ($pf -and (Test-Path -LiteralPath $pf)) { Fact "powershell.profile" $pf } }

# only the folders programs are usually dropped into, recent files only; contents are never read
$files = @()
$roots = $env:TEMP, $env:APPDATA, $env:LOCALAPPDATA, "$env:USERPROFILE\Downloads", $env:ProgramData, "$env:PUBLIC"
foreach ($root in $roots) {
  $files += Get-ChildItem -LiteralPath $root -Recurse -File -Depth 3 -Force |
    Where-Object { $_.Extension -match '^\.(exe|dll|scr|bat|cmd|ps1|vbs|js|jse|hta|lnk|iso)$' -and $_.LastWriteTime -gt (Get-Date).AddDays(-45) -and $_.Extension -ne ".lnk" } |
    Sort-Object LastWriteTime -Descending | Select-Object -First 150 | ForEach-Object {
      [pscustomobject]@{ name = $_.Name; path = $_.FullName; extension = $_.Extension.ToLower(); age_days = [int]((Get-Date) - $_.LastWriteTime).TotalDays; signed = $(if ($_.Extension -match '^\.(exe|dll|scr)$') { Sig $_.FullName } else { "script" }) }
    }
}

# hardening and traces
$sys = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System"
Fact "uac.enabled" ((Get-ItemProperty $sys).EnableLUA -ne 0)
$smb1 = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters").SMB1
if ($smb1 -eq 1) { Fact "smb1.enabled" "True" }
$guest = Get-LocalUser | Where-Object { $_.SID.Value -like "*-501" }
if ($guest) { Fact "guest.enabled" $guest.Enabled }
$last = Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1
if ($last) { Fact "update.age_days" ([int]((Get-Date) - $last.InstalledOn).TotalDays) }
if ((Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest").UseLogonCredential -eq 1) { Fact "wdigest.cleartext" "True" }
foreach ($p in (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa")."Security Packages") { if ($p -and $p -ne '""') { Fact "lsa.package" $p } }
foreach ($s in Get-CimInstance Win32_Service) { if ($s.PathName -and $s.PathName -notmatch '^"' -and $s.PathName -match '^[A-Za-z]:\\[^"]* [^"]*?\.exe' -and $s.PathName -notmatch '^[A-Za-z]:\\Windows\\') { Fact "service.unquoted" "$($s.Name): $($s.PathName)" } }
foreach ($t in Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddDays(-30) } | Select-Object -First 20) { Fact "defender.detection" "$($t.InitialDetectionTime.ToString('yyyy-MM-dd')) $($t.Resources -join ' ')" }
if ($admin) { foreach ($j in Get-BitsTransfer -AllUsers) { foreach ($f in $j.FileList) { Fact "bits.job" "$($j.DisplayName): $($f.RemoteName)" } } }

$facts = [pscustomobject]@{ admin = $admin; computer = $env:COMPUTERNAME; autoruns = @($autoruns); processes = @($processes); connections = $connections; repeats = @($repeats); system = @($system); files = @($files) }
$json = $facts | ConvertTo-Json -Depth 4 -Compress
if ($Out) { [IO.File]::WriteAllText($Out, $json, (New-Object Text.UTF8Encoding $false)); Write-Host "Done." } else { $json }
