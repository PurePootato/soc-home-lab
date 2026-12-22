<#
  SOC lab - network isolation of a Windows endpoint (Wazuh active response).

  Called by soc-isolate.cmd / soc-release.cmd from
  C:\Program Files (x86)\ossec-agent\active-response\bin\ when the Wazuh manager runs
  the "soc-isolate" or "soc-release" active response on this agent.

  Isolate:  Windows Firewall blocks ALL inbound and outbound traffic except the Wazuh manager,
            so the SOC keeps telemetry and can release the host remotely.
            Block rules are used (not only "default outbound = block") because explicit block
            rules override every built-in allow rule.
  Release:  removes the isolation rules and restores the firewall profiles saved before isolation.

  Wazuh 4.x sends a JSON message on STDIN. It is only logged here: the action is chosen by -Mode,
  so the script also works when started by hand:
      powershell -ExecutionPolicy Bypass -File soc-isolate.ps1 -Mode isolate
      powershell -ExecutionPolicy Bypass -File soc-isolate.ps1 -Mode release
#>
param(
  [ValidateSet('isolate', 'release', 'status')][string]$Mode = 'status',
  [string]$Manager = ''
)
$ErrorActionPreference = 'Stop'
$group    = 'SOC-Lab-Isolation'
$stateDir = Join-Path $env:ProgramData 'SOC-Lab'
$saved    = Join-Path $stateDir 'firewall-before-isolation.json'
$marker   = Join-Path $stateDir 'isolated.json'
$agentDir = 'C:\Program Files (x86)\ossec-agent'
$arLog    = Join-Path $agentDir 'active-response\active-responses.log'
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null

function Write-Log([string]$msg) {
  $line = '{0} soc-isolate[{1}]: {2}' -f (Get-Date).ToString('yyyy/MM/dd HH:mm:ss'), $Mode, $msg
  foreach ($f in @($arLog, (Join-Path $stateDir 'isolation.log'))) {
    try { Add-Content -Path $f -Value $line -Encoding UTF8 } catch { }
  }
}

# --- read the Wazuh message from STDIN without ever blocking (manual runs have no input) ---
$stdinMsg = ''
try {
  if ([Console]::IsInputRedirected) {
    $task = [Console]::In.ReadLineAsync()
    if ($task.Wait(3000)) { $stdinMsg = [string]$task.Result }
  }
} catch { }
if ($stdinMsg) {
  try {
    $j = $stdinMsg | ConvertFrom-Json
    Write-Log ("wazuh command=" + $j.command + " program=" + $j.parameters.program)
  } catch { Write-Log 'stdin was not JSON (ignored)' }
}

# --- the manager address comes from the agent config, so the exception always matches ---
if (-not $Manager) {
  try {
    [xml]$conf = '<r>' + ((Get-Content (Join-Path $agentDir 'ossec.conf') -Raw) -replace '<\?xml[^>]*\?>', '') + '</r>'
    $Manager = @($conf.r.ossec_config.client.server.address | Where-Object { $_ })[0]
  } catch { }
}
if ($Manager -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { $Manager = '192.168.56.101' }

function Get-AllExceptRanges([string]$ip) {
  # IPv4 ranges covering everything except $ip, plus all of IPv6.
  $b = [Net.IPAddress]::Parse($ip).GetAddressBytes(); [Array]::Reverse($b)
  $n = [BitConverter]::ToUInt32($b, 0)
  $toIp = { param([uint32]$v) $x = [BitConverter]::GetBytes($v); [Array]::Reverse($x); ([Net.IPAddress]$x).ToString() }
  $r = @()
  if ($n -gt 0) { $r += ('0.0.0.0-' + (& $toIp ([uint32]($n - 1)))) }
  if ($n -lt [uint32]::MaxValue) { $r += ((& $toIp ([uint32]($n + 1))) + '-255.255.255.255') }
  $r += '::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'
  return $r
}

function Show-Banner([string]$text) {
  # Tell the logged-on user what happened (best effort; msg.exe is missing on some editions).
  # Under the 32-bit Wazuh agent System32 is redirected to SysWOW64, which has no msg.exe: try Sysnative first.
  $exe = @("$env:WINDIR\Sysnative\msg.exe", "$env:WINDIR\System32\msg.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
  if (-not $exe) { Write-Log 'banner: msg.exe not found'; return }
  try { Start-Process -FilePath $exe -ArgumentList @('*', '/TIME:120', "`"$text`"") -WindowStyle Hidden; Write-Log "banner shown via $exe" }
  catch { Write-Log "banner failed: $($_.Exception.Message)" }
}

switch ($Mode) {
  'isolate' {
    if (-not (Test-Path $saved)) {
      Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction |
        ConvertTo-Json | Set-Content -Path $saved -Encoding UTF8
    }
    Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    $others = Get-AllExceptRanges $Manager
    New-NetFirewallRule -Group $group -DisplayName 'SOC isolation - allow Wazuh manager (out)' -Direction Outbound -RemoteAddress $Manager -Action Allow -Profile Any | Out-Null
    New-NetFirewallRule -Group $group -DisplayName 'SOC isolation - allow Wazuh manager (in)'  -Direction Inbound  -RemoteAddress $Manager -Action Allow -Profile Any | Out-Null
    New-NetFirewallRule -Group $group -DisplayName 'SOC isolation - block everything else (out)' -Direction Outbound -RemoteAddress $others -Action Block -Profile Any | Out-Null
    New-NetFirewallRule -Group $group -DisplayName 'SOC isolation - block everything else (in)'  -Direction Inbound  -RemoteAddress $others -Action Block -Profile Any | Out-Null
    Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block
    [ordered]@{ isolated_at_utc = (Get-Date).ToUniversalTime().ToString('o'); manager = $Manager } |
      ConvertTo-Json | Set-Content -Path $marker -Encoding UTF8
    Write-Log "host ISOLATED - only $Manager is reachable"
    Show-Banner 'SOC: this computer has been isolated from the network by the security team because of suspicious activity. Do not turn it off. Contact the SOC.'
  }
  'release' {
    Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    # Fixed 2026-12-20: Windows PowerShell 5.1 ConvertFrom-Json emits a JSON array as ONE object, so the old
    # foreach over @(...) saw a single item with array-valued fields and turned the firewall OFF on release.
    # Now: assign first (unrolls the array), restore only the default actions, and the firewall always stays ON -
    # a containment tool must never leave the host weaker than before.
    if (Test-Path $saved) {
      $profiles = Get-Content $saved -Raw | ConvertFrom-Json
      foreach ($p in $profiles) {
        # ConvertTo-Json stores enums as numbers: Action 2 = Allow, 4 = Block
        $inb  = if ("$($p.DefaultInboundAction)"  -in @('2', 'Allow')) { 'Allow' } elseif ("$($p.DefaultInboundAction)"  -in @('4', 'Block')) { 'Block' } else { 'NotConfigured' }
        $outb = if ("$($p.DefaultOutboundAction)" -in @('4', 'Block')) { 'Block' } elseif ("$($p.DefaultOutboundAction)" -in @('2', 'Allow')) { 'Allow' } else { 'NotConfigured' }
        Set-NetFirewallProfile -Name "$($p.Name)" -Enabled True -DefaultInboundAction $inb -DefaultOutboundAction $outb
      }
      Remove-Item $saved -Force
    } else {
      Set-NetFirewallProfile -All -Enabled True -DefaultOutboundAction Allow
    }
    Remove-Item $marker -Force -ErrorAction SilentlyContinue
    Write-Log 'host RELEASED - firewall restored'
    Show-Banner 'SOC: network access has been restored on this computer.'
  }
  'status' {
    $rules = @(Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue)
    [pscustomobject]@{
      isolated      = (Test-Path $marker)
      manager       = $Manager
      rules         = $rules.Count
      profiles      = (Get-NetFirewallProfile | ForEach-Object { "$($_.Name): in=$($_.DefaultInboundAction) out=$($_.DefaultOutboundAction)" }) -join '; '
    }
  }
}
exit 0
