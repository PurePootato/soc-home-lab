<#
.SYNOPSIS
  Installs Atomic Red Team (Red Canary) on the lab victim VM.

.DESCRIPTION
  Run ONLY inside the isolated Win11-Victim VM, from an elevated PowerShell:
    powershell -ExecutionPolicy Bypass -File \\VBoxSvr\soc-lab\attack-simulations\install-atomic-red-team.ps1

  - Adds a Microsoft Defender exclusion for C:\AtomicRedTeam only. Without it Defender deletes the
    test files before they run. Defender stays on for everything else, so its detections still reach Wazuh.
  - Installs the Invoke-AtomicRedTeam PowerShell module and the atomics library.
#>
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ProgressPreference = 'SilentlyContinue'

function Write-Step($text) { Write-Host "`n==> $text" -ForegroundColor Cyan }
function Write-Ok($text)   { Write-Host "    [OK] $text" -ForegroundColor Green }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run this script from PowerShell opened with "Run as administrator".' }
if (-not (Get-Service WazuhSvc -ErrorAction SilentlyContinue)) {
    throw 'This does not look like the lab victim VM (no Wazuh agent). Aborting.'
}

$artRoot = 'C:\AtomicRedTeam'

Write-Step 'Defender exclusion for the Atomic Red Team folder only'
New-Item -ItemType Directory -Force -Path $artRoot | Out-Null
Add-MpPreference -ExclusionPath $artRoot
Write-Ok "Excluded $artRoot"

Write-Step 'Preparing PowerShell Gallery'
if (-not (Get-PackageProvider -ListAvailable -Name NuGet -ErrorAction SilentlyContinue)) {
    Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force | Out-Null
}
Set-PSRepository -Name PSGallery -InstallationPolicy Trusted
Write-Ok 'NuGet provider and PSGallery ready'

Write-Step 'Installing Invoke-AtomicRedTeam and the atomics library (2-5 minutes)'
$installer = Invoke-WebRequest 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing
Invoke-Expression $installer.Content
Install-AtomicRedTeam -InstallPath $artRoot -getAtomics -Force
Write-Ok 'Installed'

Write-Step 'Check'
Import-Module "$artRoot\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force
$count = (Get-ChildItem "$artRoot\atomics" -Directory -Filter 'T*').Count
Write-Ok "$count techniques available"
Invoke-AtomicTest T1082 -ShowDetailsBrief

Write-Host "`nDone. Atomic Red Team is in $artRoot." -ForegroundColor Cyan
