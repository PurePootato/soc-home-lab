<#
  SOC lab - full attack chain in one run. It only calls tests that were already run and verified one by one.
  Run inside Win11-Victim, PowerShell as Administrator:
    powershell -ExecutionPolicy Bypass -File \\VBoxSvr\soc-lab\attack-simulations\run-attack-chain.ps1

  Stage                       What runs                                         Expected detection
  1 Discovery                 Atomic Red Team T1082, T1033, T1016               100110 discovery burst (lvl 12)
  2 Persistence               Atomic Red Team T1053.005 test 1 (logon task)     100200 / 100201 (lvl 10)
  3 Execution / evasion       detections\test-new-rules.ps1:                    100411 encoded PowerShell (lvl 12)
    + backdoor account          encoded PowerShell, new local admin               100422 backdoor admin (lvl 13)
  4 Stolen cloud key          honeytoken\simulate-attacker.ps1                  Canarytokens -> P1 (lvl 13)

  Do NOT approve isolation in Tines until CHAIN-DONE: stage 4 needs internet.
  Cleanup is automatic: the logon task is removed, the test admin deletes itself.
#>
#Requires -RunAsAdministrator
param([int]$PauseSeconds = 20)
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DESKTOP-4R9QOPD') { throw 'Lab VM only (DESKTOP-4R9QOPD).' }

$lab = '\\VBoxSvr\soc-lab'
$ps64 = "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
Import-Module 'C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1' -Force
$PSDefaultParameterValues = @{ 'Invoke-AtomicTest:PathToAtomicsFolder' = 'C:\AtomicRedTeam\atomics' }

function Show-Stage([int]$n, [string]$title) {
  Write-Host ''
  Write-Host ("=" * 64) -ForegroundColor DarkCyan
  Write-Host (" STAGE {0}/4  {1}   [{2:HH:mm:ss} UTC]" -f $n, $title, (Get-Date).ToUniversalTime()) -ForegroundColor Cyan
  Write-Host ("=" * 64) -ForegroundColor DarkCyan
}
function Wait-Next { if ($PauseSeconds -gt 0) { Write-Host "... next stage in $PauseSeconds s"; Start-Sleep $PauseSeconds } }

$start = (Get-Date).ToUniversalTime()
if (-not (Test-Path "$env:USERPROFILE\.aws\credentials")) { & $ps64 -NoProfile -ExecutionPolicy Bypass -File "$lab\honeytoken\plant-decoy-key.ps1" }

try {
  Show-Stage 1 'Discovery - who am I, what is this machine, what network'
  foreach ($t in 'T1082', 'T1033', 'T1016') { Invoke-AtomicTest $t -TestNumbers 1 }
  Wait-Next

  Show-Stage 2 'Persistence - scheduled task at logon'
  Invoke-AtomicTest T1053.005 -TestNumbers 1
  Wait-Next

  Show-Stage 3 'Encoded PowerShell + backdoor administrator'
  & $ps64 -NoProfile -ExecutionPolicy Bypass -File "$lab\detections\test-new-rules.ps1"
  Wait-Next

  Show-Stage 4 'Stolen AWS key used from outside'
  & $ps64 -NoProfile -ExecutionPolicy Bypass -File "$lab\honeytoken\simulate-attacker.ps1"
}
finally {
  Write-Host ''
  Write-Host 'cleanup: removing the persistence task'
  Invoke-AtomicTest T1053.005 -TestNumbers 1 -Cleanup | Out-Null
}

Write-Host ''
Write-Host ("CHAIN-DONE  {0:HH:mm:ss} -> {1:HH:mm:ss} UTC. Now review the case in Tines and decide on isolation." -f $start, (Get-Date).ToUniversalTime()) -ForegroundColor Green
