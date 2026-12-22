<#
  SOC lab - make Sysmon log process access to lsass.exe (Event ID 10), needed by Wazuh rule 100400.
  Run inside Win11-Victim, PowerShell as Administrator:
    powershell -ExecutionPolicy Bypass -File \\VBoxSvr\soc-lab\detections\enable-sysmon-lsass.ps1
  Finds the Sysmon config file that was installed, backs it up, adds one include rule
  (TargetImage = lsass.exe) and reloads Sysmon with it. Nothing else changes.
#>
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DESKTOP-4R9QOPD') { throw 'Lab VM only (DESKTOP-4R9QOPD).' }

$sysmon = @("$env:WINDIR\Sysmon64.exe", "$env:WINDIR\Sysmon.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $sysmon) { throw 'Sysmon is not installed in C:\Windows.' }

$roots = @('C:\Sysmon', 'C:\Tools', 'C:\ProgramData', "$env:USERPROFILE", 'C:\Users\Analyst', 'C:\') | Where-Object { Test-Path $_ } | Select-Object -Unique
$cfg = foreach ($r in $roots) {
  Get-ChildItem $r -Filter '*.xml' -Recurse -Depth 3 -ErrorAction SilentlyContinue |
    Where-Object { $_.Length -lt 2MB -and (Select-String -Path $_.FullName -Pattern '<Sysmon schemaversion' -Quiet -ErrorAction SilentlyContinue) }
}
$cfg = $cfg | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $cfg) { throw 'Could not find the Sysmon config XML. Check where Sysmon and its config were installed.' }
Write-Host "Sysmon config: $($cfg.FullName)"

[xml]$x = Get-Content -Raw $cfg.FullName
$ef = $x.Sysmon.EventFiltering
$pa = $ef.SelectNodes('.//ProcessAccess[@onmatch="include"]') | Select-Object -First 1
if (-not $pa) {
  $rg = $x.CreateElement('RuleGroup'); $rg.SetAttribute('name', ''); $rg.SetAttribute('groupRelation', 'or')
  $pa = $x.CreateElement('ProcessAccess'); $pa.SetAttribute('onmatch', 'include')
  [void]$rg.AppendChild($pa); [void]$ef.AppendChild($rg)
}
if ($pa.InnerXml -match 'lsass\.exe') {
  Write-Host 'lsass.exe is already included - reloading only.'
} else {
  $ti = $x.CreateElement('TargetImage'); $ti.SetAttribute('name', 'technique_id=T1003.001,technique_name=LSASS Memory'); $ti.SetAttribute('condition', 'is')
  $ti.InnerText = 'C:\Windows\system32\lsass.exe'
  [void]$pa.AppendChild($ti)
  Copy-Item $cfg.FullName "$($cfg.FullName).bak-$(Get-Date -Format yyyyMMddHHmmss)"
  $x.Save($cfg.FullName)
  Write-Host 'Added: ProcessAccess include TargetImage = lsass.exe (backup saved next to the file).'
}
& $sysmon -c $cfg.FullName
if ($LASTEXITCODE -ne 0) { throw "Sysmon rejected the config (exit $LASTEXITCODE)." }
Write-Host 'SYSMON-LSASS-OK'
