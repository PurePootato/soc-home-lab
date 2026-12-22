<#
  Installs the SOC lab isolation active response on the Windows victim VM.
  Run inside the VM, in PowerShell as Administrator:
      powershell -ExecutionPolicy Bypass -File \\VBoxSvr\soc-lab\response\windows\install-isolation-ar.ps1 -SelfTest

  -SelfTest isolates the host for a few seconds, checks that the internet is blocked while the
  Wazuh manager is still reachable, then releases it again.
#>
param([switch]$SelfTest)
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run this in PowerShell opened as Administrator.'
}
$src = $PSScriptRoot
$bin = 'C:\Program Files (x86)\ossec-agent\active-response\bin'
if (-not (Test-Path $bin)) { throw "Wazuh agent active-response folder not found: $bin" }

foreach ($f in 'soc-isolate.ps1', 'soc-isolate.cmd', 'soc-release.cmd') {
  Copy-Item -Path (Join-Path $src $f) -Destination (Join-Path $bin $f) -Force
  Unblock-File -Path (Join-Path $bin $f) -ErrorAction SilentlyContinue
}
Write-Host "Copied isolation scripts to $bin" -ForegroundColor Green

# Repair: older release logic could leave the firewall off. Turn it on with Windows defaults if the host is not isolated.
if (-not (Test-Path "$env:ProgramData\SOC-Lab\isolated.json") -and (Get-NetFirewallProfile | Where-Object { -not $_.Enabled })) {
  Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow
  Write-Host 'Windows Firewall was off - turned back on (inbound Block, outbound Allow).' -ForegroundColor Yellow
}

# Active response must not be disabled in the agent config (it is enabled when the block is absent).
$conf = Get-Content 'C:\Program Files (x86)\ossec-agent\ossec.conf' -Raw
if ($conf -match '<active-response>\s*<disabled>yes</disabled>') {
  Write-Warning 'Active response is disabled in the agent ossec.conf - set <disabled>no</disabled> and restart WazuhSvc.'
} else {
  Write-Host 'Active response is enabled on this agent.' -ForegroundColor Green
}

$st = & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $bin 'soc-isolate.ps1') -Mode status | Out-String
Write-Host $st

if ($SelfTest) {
  $mgr = '192.168.56.101'
  Write-Host 'SELF-TEST: isolating for a few seconds...' -ForegroundColor Yellow
  cmd /c "`"$bin\soc-isolate.cmd`"" | Out-Null
  Start-Sleep -Seconds 3
  $inet = Test-NetConnection -ComputerName 1.1.1.1 -Port 443 -WarningAction SilentlyContinue -InformationLevel Quiet
  $wz   = Test-NetConnection -ComputerName $mgr -Port 1514 -WarningAction SilentlyContinue -InformationLevel Quiet
  cmd /c "`"$bin\soc-release.cmd`"" | Out-Null
  Start-Sleep -Seconds 3
  $after = Test-NetConnection -ComputerName 1.1.1.1 -Port 443 -WarningAction SilentlyContinue -InformationLevel Quiet
  Write-Host ("While isolated: internet reachable = {0} (expected False), Wazuh manager reachable = {1} (expected True)" -f $inet, $wz)
  Write-Host ("After release:  internet reachable = {0} (expected True)" -f $after)
  if (-not $inet -and $wz -and $after) { Write-Host 'SELF-TEST-OK' -ForegroundColor Green } else { Write-Host 'SELF-TEST-FAILED - send a screenshot' -ForegroundColor Red }
} else {
  Write-Host 'INSTALL-OK' -ForegroundColor Green
}
