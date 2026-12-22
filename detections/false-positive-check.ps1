<#
  SOC lab - false-positive check: everyday admin work that must NOT raise a level 10+ lab alert.
  Run inside Win11-Victim, PowerShell as Administrator:
    powershell -ExecutionPolicy Bypass -File \\VBoxSvr\soc-lab\detections\false-positive-check.ps1
  Everything it creates is removed at the end.

  Case                                              Rule that must stay quiet
  1. Check the network config (2 commands)          100110 discovery burst (needs 4+ in 2 min)
  2. Daily maintenance task at 03:00 (not logon)    100200 / 100201 persistence
  3. Logon task that starts a normal program        100201 (only shells/script hosts at logon)
  4. Normal PowerShell -Command (not encoded)       100410 / 100411 encoded PowerShell
  5. New standard user, NOT an administrator        100422 backdoor admin (100420 lvl 8 is fine)
#>
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DESKTOP-4R9QOPD') { throw 'Lab VM only (DESKTOP-4R9QOPD).' }
$start = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss')

$u = 'soclab-fp-user'
try {
Write-Host '[1/5] network check: ipconfig + hostname'
ipconfig /all | Out-Null
hostname | Out-Null

Write-Host '[2/5] daily maintenance task at 03:00'
schtasks /create /tn 'SOC-Lab-FP-DailyCleanup' /tr "$env:WINDIR\System32\cleanmgr.exe /sagerun:1" /sc daily /st 03:00 /f | Out-Null

Write-Host '[3/5] logon task that starts a normal program'
schtasks /create /tn 'SOC-Lab-FP-OpenNotepad' /tr "$env:WINDIR\System32\notepad.exe" /sc onlogon /ru $env:USERNAME /f | Out-Null

Write-Host '[4/5] normal PowerShell command'
& "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "Get-Service wuauserv | Select-Object Name,Status" | Out-Null

Write-Host '[5/5] new standard user (not admin)'
if (Get-LocalUser $u -ErrorAction SilentlyContinue) { Remove-LocalUser $u }
New-LocalUser $u -NoPassword -Description 'SOC lab FP test (auto-deleted)' | Out-Null
Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $u   # Users group
Start-Sleep 5
}
finally {
  # Always clean up, even if a step above failed.
  Write-Host 'cleanup'
  foreach ($tn in 'SOC-Lab-FP-DailyCleanup', 'SOC-Lab-FP-OpenNotepad') { schtasks /delete /tn $tn /f 2>$null | Out-Null }
  if (Get-LocalUser $u -ErrorAction SilentlyContinue) { Remove-LocalUser $u }
}

Write-Host ''
Write-Host "FP-CHECK-DONE (started $start UTC). Next: confirm in Wazuh that no rule of level 10+ fired."
