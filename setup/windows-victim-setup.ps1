<#
.SYNOPSIS
  Turns a fresh Windows 11 Enterprise Evaluation VM into the "victim" endpoint of the SOC home lab.

.DESCRIPTION
  One command, safe to re-run. It:
    1. Enables advanced audit policy (process creation with command line, logons, services,
       scheduled tasks, account and group changes) and PowerShell script block / module logging.
    2. Installs Sysmon with the sysmon-modular config (olafhartong) - falls back to SwiftOnSecurity.
    3. Installs the Wazuh agent, enrolls it with the Wazuh manager and ships the Sysmon,
       PowerShell and Defender event channels in addition to Application/Security/System.
    4. Prints a short health check.

  Run it ONLY inside the isolated lab VM, from an elevated PowerShell:
    powershell -ExecutionPolicy Bypass -File \\VBoxSvr\soc-lab\setup\windows-victim-setup.ps1

.PARAMETER WazuhManager
  IP of the Wazuh SIEM VM on the host-only network (default 192.168.56.101).

.PARAMETER AgentName
  Name the endpoint gets in Wazuh (default: this computer's name).
#>
param(
    [string]$WazuhManager = '192.168.56.101',
    [string]$AgentName    = $env:COMPUTERNAME,
    [string]$WazuhVersion = '4.14.11-1'
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ProgressPreference = 'SilentlyContinue'   # makes Invoke-WebRequest much faster in Windows PowerShell 5.1

function Write-Step($text) { Write-Host "`n==> $text" -ForegroundColor Cyan }
function Write-Ok($text)   { Write-Host "    [OK] $text" -ForegroundColor Green }
function Write-Warn($text) { Write-Host "    [!]  $text" -ForegroundColor Yellow }

# --- 0. Pre-flight -----------------------------------------------------------------------------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run this script from PowerShell opened with "Run as administrator".' }

Write-Step "Checking that the Wazuh manager $WazuhManager is reachable"
foreach ($port in 1514, 1515) {
    if ((Test-NetConnection $WazuhManager -Port $port -WarningAction SilentlyContinue).TcpTestSucceeded) {
        Write-Ok "port $port open"
    } else {
        throw "Cannot reach $WazuhManager`:$port. Is the Wazuh-SIEM VM running and on the host-only network?"
    }
}

$work = Join-Path $env:ProgramData 'soc-lab-setup'
New-Item -ItemType Directory -Force -Path $work | Out-Null

function Get-File($url, $dest) {
    Invoke-WebRequest -Uri $url -OutFile $dest -UseBasicParsing
    if (-not (Test-Path $dest) -or (Get-Item $dest).Length -eq 0) { throw "Download failed: $url" }
}

function Assert-Signed($path, $expectedSigner) {
    $sig = Get-AuthenticodeSignature $path
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch $expectedSigner) {
        throw "Signature check failed for $path (status: $($sig.Status), signer: $($sig.SignerCertificate.Subject))"
    }
    Write-Ok "$(Split-Path $path -Leaf) is signed by $expectedSigner"
}

# --- 1. Audit policy and PowerShell logging ----------------------------------------------------
Write-Step 'Enabling audit policy'
$subcategories = @(
    'Process Creation',              # 4688
    'Process Termination',           # 4689
    'Logon',                         # 4624 / 4625
    'Special Logon',                 # 4672
    'Credential Validation',         # 4776
    'User Account Management',       # 4720 / 4722 / 4738
    'Security Group Management',     # 4728 / 4732
    'Security System Extension',     # 4697 service installed
    'Other Object Access Events',    # 4698 / 4702 scheduled tasks
    'Audit Policy Change',           # 4719
    'Sensitive Privilege Use'        # 4673 / 4674
)
foreach ($s in $subcategories) {
    auditpol /set /subcategory:"$s" /success:enable /failure:enable | Out-Null
    Write-Ok $s
}

# Include the full command line in 4688 events
$auditKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item -Path $auditKey -Force | Out-Null
Set-ItemProperty -Path $auditKey -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord
Write-Ok 'Command line in process creation events'

# PowerShell script block logging (4104) and module logging (4103)
$psKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
New-Item -Path "$psKey\ScriptBlockLogging" -Force | Out-Null
Set-ItemProperty -Path "$psKey\ScriptBlockLogging" -Name EnableScriptBlockLogging -Value 1 -Type DWord
New-Item -Path "$psKey\ModuleLogging\ModuleNames" -Force | Out-Null
Set-ItemProperty -Path "$psKey\ModuleLogging" -Name EnableModuleLogging -Value 1 -Type DWord
Set-ItemProperty -Path "$psKey\ModuleLogging\ModuleNames" -Name '*' -Value '*'
Write-Ok 'PowerShell script block and module logging'

# Bigger logs so nothing rolls over during a test
wevtutil sl Security /ms:268435456
wevtutil sl 'Microsoft-Windows-PowerShell/Operational' /ms:134217728
Write-Ok 'Security log 256 MB, PowerShell log 128 MB'

# --- 2. Sysmon ---------------------------------------------------------------------------------
Write-Step 'Installing Sysmon'
$sysmonZip = Join-Path $work 'Sysmon.zip'
$sysmonDir = Join-Path $work 'Sysmon'
Get-File 'https://download.sysinternals.com/files/Sysmon.zip' $sysmonZip
Expand-Archive -Path $sysmonZip -DestinationPath $sysmonDir -Force
$sysmonExe = Join-Path $sysmonDir 'Sysmon64.exe'
Assert-Signed $sysmonExe 'Microsoft'

$sysmonCfg = Join-Path $work 'sysmonconfig.xml'
try {
    Get-File 'https://github.com/olafhartong/sysmon-modular/releases/latest/download/sysmonconfig.xml' $sysmonCfg
    Write-Ok 'Config: sysmon-modular (olafhartong)'
} catch {
    Write-Warn 'sysmon-modular not available, using SwiftOnSecurity config'
    Get-File 'https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml' $sysmonCfg
}

if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
    & $sysmonExe -c $sysmonCfg | Out-Null
    Write-Ok 'Sysmon already installed - config updated'
} else {
    & $sysmonExe -accepteula -i $sysmonCfg | Out-Null
    Write-Ok 'Sysmon installed'
}

# --- 3. Wazuh agent ----------------------------------------------------------------------------
Write-Step "Installing Wazuh agent $WazuhVersion"
$ossecDir  = 'C:\Program Files (x86)\ossec-agent'
$ossecConf = Join-Path $ossecDir 'ossec.conf'

if (-not (Get-Service WazuhSvc -ErrorAction SilentlyContinue)) {
    $msi = Join-Path $work "wazuh-agent-$WazuhVersion.msi"
    Get-File "https://packages.wazuh.com/4.x/windows/wazuh-agent-$WazuhVersion.msi" $msi
    Assert-Signed $msi 'Wazuh'
    $msiArgs = @('/i', "`"$msi`"", '/q',
                 "WAZUH_MANAGER=$WazuhManager",
                 "WAZUH_REGISTRATION_SERVER=$WazuhManager",
                 "WAZUH_AGENT_NAME=$AgentName")
    $p = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Wazuh agent installer failed with exit code $($p.ExitCode)" }
    Write-Ok "Agent installed and enrolled as '$AgentName'"
} else {
    Write-Ok 'Agent already installed'
}

# Ship extra event channels
$conf = Get-Content $ossecConf -Raw
if ($conf -notmatch 'Microsoft-Windows-Sysmon/Operational') {
    $extra = @'

  <!-- SOC home lab: extra event channels -->
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Microsoft-Windows-PowerShell/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Microsoft-Windows-Windows Defender/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Microsoft-Windows-TaskScheduler/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

</ossec_config>
'@
    $idx  = $conf.LastIndexOf('</ossec_config>')
    $conf = $conf.Substring(0, $idx) + $extra.TrimStart("`r", "`n") + $conf.Substring($idx + '</ossec_config>'.Length)
    Copy-Item $ossecConf "$ossecConf.bak" -Force
    [IO.File]::WriteAllText($ossecConf, $conf, (New-Object Text.UTF8Encoding $false))
    Write-Ok 'Added Sysmon, PowerShell, Defender and Task Scheduler channels'
} else {
    Write-Ok 'Event channels already configured'
}

Restart-Service WazuhSvc
Write-Ok 'Wazuh agent service restarted'

# --- 4. Health check ---------------------------------------------------------------------------
Write-Step 'Health check'
Start-Sleep -Seconds 15
$sysmon = Get-Service Sysmon64 -ErrorAction SilentlyContinue
$wazuh  = Get-Service WazuhSvc -ErrorAction SilentlyContinue
"    Sysmon64 service : $($sysmon.Status)"
"    WazuhSvc service : $($wazuh.Status)"
$log = Join-Path $ossecDir 'ossec.log'
$connected = $null
for ($i = 0; $i -lt 12 -and -not $connected; $i++) {   # the first connection can take up to a minute
    $connected = Select-String -Path $log -Pattern 'Connected to the server' -ErrorAction SilentlyContinue | Select-Object -Last 1
    if (-not $connected) { Start-Sleep -Seconds 5 }
}
if ($connected) { Write-Ok "Agent connected: $($connected.Line.Trim())" }
else            { Write-Warn "No 'Connected to the server' line yet - check $log in a minute" }

$events = (Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 5 -ErrorAction SilentlyContinue | Measure-Object).Count
if ($events -gt 0) { Write-Ok 'Sysmon is writing events' } else { Write-Warn 'No Sysmon events yet' }

Write-Host "`nDone. Open the Wazuh dashboard -> Agents: '$AgentName' should be Active." -ForegroundColor Cyan
