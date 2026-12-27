# Harmless practice samples so you can watch the check catch and clean something. -Remove takes them away again.
param([switch]$Remove)
$dir = Join-Path $env:TEMP "agent-team-practice"
$key = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
if ($Remove) {
  Remove-ItemProperty -LiteralPath $key -Name "AgentTeamPractice" -ErrorAction SilentlyContinue
  if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
  Write-Output "removed"
} else {
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  Set-Content -LiteralPath (Join-Path $dir "invoice.pdf.exe") -Value "practice sample: this is plain text, not a program"
  Set-Content -LiteralPath (Join-Path $dir "practice.cmd") -Value "@rem practice sample, does nothing"
  New-ItemProperty -LiteralPath $key -Name "AgentTeamPractice" -Value ('"' + (Join-Path $dir "practice.cmd") + '"') -PropertyType String -Force | Out-Null
  Write-Output "planted"
}
