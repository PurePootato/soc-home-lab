<#
  SOC lab - check that the new Wazuh rules fire. Harmless: nothing is read, dumped or kept.
  Run inside Win11-Victim, PowerShell as Administrator:
    powershell -ExecutionPolicy Bypass -File \\VBoxSvr\soc-lab\detections\test-new-rules.ps1
  1. Rule 100410: PowerShell with an encoded command (it only prints a line).
  2. Rule 100400: open a handle to lsass.exe with query+read rights, then close it at once (Sysmon EID 10).
  3. Rules 100420/100421/100422: create a local test user, add it to Administrators, delete it again.
#>
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DESKTOP-4R9QOPD') { throw 'Lab VM only (DESKTOP-4R9QOPD).' }

Write-Host '[1/3] encoded PowerShell'
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'SOC lab: encoded command test'"))
& "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -EncodedCommand $enc

Write-Host '[2/3] handle to lsass (opened and closed, nothing read)'
Add-Type -Namespace SocLab -Name Native -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError=true)] public static extern System.IntPtr OpenProcess(uint access, bool inherit, int pid);
[DllImport("kernel32.dll")] public static extern bool CloseHandle(System.IntPtr h);
'@
$h = [SocLab.Native]::OpenProcess(0x1010, $false, (Get-Process lsass).Id)
Write-Host "    handle opened: $($h -ne [IntPtr]::Zero)"
if ($h -ne [IntPtr]::Zero) { [void][SocLab.Native]::CloseHandle($h) }

Write-Host '[3/3] test admin account (created, promoted, removed)'
$u = 'soclab-test-admin'
if (Get-LocalUser $u -ErrorAction SilentlyContinue) { Remove-LocalUser $u }
New-LocalUser $u -NoPassword -Description 'SOC lab rule test - deleted by the script' | Out-Null
Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $u
Start-Sleep 3
Remove-LocalUser $u
Write-Host "    $u created, added to Administrators, deleted"

Write-Host ''
Write-Host 'RULE-TEST-DONE - Wazuh alerts should appear within ~1 minute.'
