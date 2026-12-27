# Carries out only the cleanup steps the owner confirmed (plan file). Every step is saved first so it can be undone.
# Files are moved into quarantine, never deleted here; deleting is a separate step ("purge").
param([Parameter(Mandatory)][string]$Plan, [string]$Result = "", [string]$Store = "", [string]$PlanSha256 = "")
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
if (-not $Store) { $Store = Join-Path $env:LOCALAPPDATA "AgentTeamQuarantine" }
$manifest = Join-Path $Store "manifest.json"
New-Item -ItemType Directory -Force -Path $Store | Out-Null
# (two steps on purpose: Windows PowerShell 5.1 keeps a JSON list as one object if piped straight into @())
$items = @(); if (Test-Path -LiteralPath $manifest) { $read = Get-Content -LiteralPath $manifest -Raw -Encoding UTF8 | ConvertFrom-Json; $items = @($read) }
function Save { ConvertTo-Json -InputObject @($script:items) -Depth 4 | Set-Content -LiteralPath $manifest -Encoding UTF8 }

# folders whose files this script never moves, whatever the plan says
function Protected($p, $picked) {
  $full = [IO.Path]::GetFullPath($p)
  if ($env:SystemRoot -and $full.StartsWith("$env:SystemRoot\", 'OrdinalIgnoreCase') -and -not $full.StartsWith("$env:SystemRoot\Temp\", 'OrdinalIgnoreCase')) { return $true }
  $keep = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:OneDrive)
  if ($picked) { $names = @() } else { $names = "MyDocuments", "Desktop", "MyPictures", "MyVideos", "MyMusic" }  # picked: a file the owner chose to inspect
  if ($picked) { $keep = @($env:ProgramFiles, ${env:ProgramFiles(x86)}) }
  foreach ($n in $names) { $keep += [Environment]::GetFolderPath($n) }
  foreach ($k in $keep) { if ($k -and $full.StartsWith($k.TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar, 'OrdinalIgnoreCase')) { return $true } }
  return $false
}

function Do-Step($s) {
  switch ($s.action) {
    "quarantine" {
      if (Protected $s.path $s.picked) { throw "protected folder, left alone" }
      if (-not (Test-Path -LiteralPath $s.path -PathType Leaf)) { throw "file not found" }
      $hash = (Get-FileHash -LiteralPath $s.path -Algorithm SHA256).Hash
      $to = Join-Path $Store ($s.id + ".quarantined")
      Move-Item -LiteralPath $s.path -Destination $to
      return @{ from = $s.path; to = $to; sha256 = $hash }
    }
    "run" {
      $i = $s.name.LastIndexOf('\'); $key = $s.name.Substring(0, $i); $value = $s.name.Substring($i + 1)
      if ($key -notmatch '^HK(LM|CU):\\Software\\(WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion\\(Run|RunOnce|Policies\\Explorer\\Run)$') { throw "not a start-up key" }
      $item = Get-Item -LiteralPath $key
      $old = $item.GetValue($value, $null, 'DoNotExpandEnvironmentNames'); $kind = "$($item.GetValueKind($value))"
      Remove-ItemProperty -LiteralPath $key -Name $value
      return @{ key = $key; value = $value; data = "$old"; kind = $kind }
    }
    "task" {
      $i = $s.name.LastIndexOf('\'); $folder = $s.name.Substring(0, $i + 1); $task = $s.name.Substring($i + 1)
      if ($folder -like '\Microsoft\*') { throw "Windows task, left alone" }
      Disable-ScheduledTask -TaskPath $folder -TaskName $task | Out-Null
      return @{ folder = $folder; task = $task }
    }
    "service" {
      $svc = Get-CimInstance Win32_Service -Filter ("Name='" + ($s.name -replace "'", "''") + "'")
      if (-not $svc) { throw "service not found" }
      Set-Service -Name $s.name -StartupType Disabled
      Stop-Service -Name $s.name -Force -ErrorAction SilentlyContinue
      return @{ service = $s.name; start = "$($svc.StartMode)" }
    }
    "process" {
      $p = Get-Process -Id $s.pid
      if ($p.Path -ne $s.path) { throw "that process number now belongs to something else" }
      Stop-Process -Id $s.pid -Force
      return @{ stopped = $s.path }
    }
    "proxy" {
      $k = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
      $old = Get-ItemProperty $k
      Set-ItemProperty $k ProxyEnable 0
      if ($old.AutoConfigURL) { Remove-ItemProperty $k AutoConfigURL }
      return @{ enable = $old.ProxyEnable; server = "$($old.ProxyServer)"; pac = "$($old.AutoConfigURL)" }
    }
    "hosts" {
      $file = "$env:SystemRoot\System32\drivers\etc\hosts"
      $backup = Join-Path $Store ($s.id + ".hosts")
      Copy-Item -LiteralPath $file -Destination $backup
      $lines = Get-Content -LiteralPath $file | ForEach-Object { if ($_.Trim() -eq $s.line) { "# disabled by agent team: $_" } else { $_ } }
      Set-Content -LiteralPath $file -Value $lines
      return @{ file = $file; line = $s.line }
    }
    default { throw "unknown action" }
  }
}

function Undo-Step($e) {
  $d = $e.saved
  switch ($e.action) {
    "quarantine" { if (Test-Path -LiteralPath $d.from) { throw "a file already exists there" }; Move-Item -LiteralPath $d.to -Destination $d.from }
    "run" { New-ItemProperty -LiteralPath $d.key -Name $d.value -Value $d.data -PropertyType $d.kind -Force | Out-Null }
    "task" { Enable-ScheduledTask -TaskPath $d.folder -TaskName $d.task | Out-Null }
    "service" { $map = @{ Auto = "Automatic"; Manual = "Manual"; Disabled = "Disabled" }; Set-Service -Name $d.service -StartupType $map[$d.start] }
    "proxy" {
      $k = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
      Set-ItemProperty $k ProxyEnable $d.enable
      if ($d.pac) { Set-ItemProperty $k AutoConfigURL $d.pac }
    }
    "hosts" { Set-Content -LiteralPath $d.file -Value (Get-Content -LiteralPath $d.file | ForEach-Object { $_.Replace("# disabled by agent team: ", "") }) }
    default { throw "this step cannot be undone" }
  }
}

$out = @()
if ($PlanSha256 -and (Get-FileHash -LiteralPath $Plan -Algorithm SHA256).Hash -ne $PlanSha256) { throw "the plan file changed after you confirmed it, nothing was done" }
$steps = Get-Content -LiteralPath $Plan -Raw -Encoding UTF8 | ConvertFrom-Json
foreach ($s in @($steps)) {
  try {
    if ($s.action -eq "undo" -or $s.action -eq "purge") {
      $e = $items | Where-Object id -eq $s.id | Select-Object -First 1
      if (-not $e) { throw "not in quarantine" }
      if ($s.action -eq "undo") { Undo-Step $e }
      elseif ($e.action -eq "quarantine") { Remove-Item -LiteralPath (Join-Path $Store ($e.id + ".quarantined")) }
      else { throw "only quarantined files can be deleted" }
      $items = @($items | Where-Object id -ne $s.id); Save
    } else {
      $saved = Do-Step $s
      $items += [pscustomobject]@{ id = $s.id; action = $s.action; label = $s.label; saved = $saved; time = (Get-Date -Format s) }; Save
    }
    $out += [pscustomobject]@{ id = $s.id; action = $s.action; ok = $true; error = "" }
  } catch {
    $out += [pscustomobject]@{ id = $s.id; action = $s.action; ok = $false; error = "$($_.Exception.Message)" }
  }
}
$json = ConvertTo-Json -InputObject ([pscustomobject]@{ steps = @($out); quarantine = @($items) }) -Depth 5 -Compress
if ($Result) { [IO.File]::WriteAllText($Result, $json, (New-Object Text.UTF8Encoding $false)); Write-Host "Done." } else { $json }
