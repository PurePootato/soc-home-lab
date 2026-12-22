<#
  Copies the isolation bridge to the Wazuh manager VM and runs its installer.
  Run on the HOST (your Windows PC), not inside a VM:
      powershell -ExecutionPolicy Bypass -File deploy-to-wazuh.ps1
  Push mode (default): asks for the wazuh-user SSH password once.
  Poll mode (-Mode poll): asks for the password twice (copy + install) and then for the Tines API key
  (hidden input, goes straight to the Wazuh VM, never stored on this PC).
#>
param([string]$Target = 'wazuh-user@192.168.56.101', [ValidateSet('push', 'poll')][string]$Mode = 'push')
$ErrorActionPreference = 'Stop'
$src = Join-Path $PSScriptRoot 'wazuh'
if (-not (Test-Path (Join-Path $src 'lab.env'))) { throw "lab.env is missing in $src" }

# Linux needs LF line endings - make clean copies in a temp folder.
$tmp = Join-Path $env:TEMP 'soc-isolation'
Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $tmp | Out-Null
foreach ($f in 'install-isolation-wazuh.sh', 'soc-isolation-poller.py', 'soc-isolation-receiver.py', 'soc-isolation-poller.service',
               'soc-isolation-receiver.service', 'soc-tunnel.service', 'soc-tunnel-url', 'soc-isolation-ar.conf.xml', 'lab.env') {
  $text = [IO.File]::ReadAllText((Join-Path $src $f)) -replace "`r`n", "`n"
  [IO.File]::WriteAllText((Join-Path $tmp $f), $text, (New-Object Text.UTF8Encoding $false))
}

if ($Mode -eq 'push') {
  # One SSH login: stream a tar archive into the session and install from it (push mode asks no questions).
  $tgz = Join-Path $env:TEMP 'soc-isolation.tgz'
  & tar.exe -czf $tgz -C $tmp .
  if ($LASTEXITCODE -ne 0) { throw 'tar failed' }
  Remove-Item $tmp -Recurse -Force
  Write-Host "Copying and installing in push mode - enter the wazuh-user password once" -ForegroundColor Cyan
  $remote = 'rm -rf /tmp/soc-isolation && mkdir -p /tmp/soc-isolation && tar -xzf - -C /tmp/soc-isolation && sudo bash /tmp/soc-isolation/install-isolation-wazuh.sh; rm -rf /tmp/soc-isolation'
  $keyFile = Join-Path $env:USERPROFILE '.ssh\soc_lab_wazuh'
  $idArg = if (Test-Path $keyFile) { "-i `"$keyFile`" " } else { '' }
  cmd.exe /c "ssh $idArg$Target `"$remote`" < `"$tgz`""
  Remove-Item $tgz -Force -ErrorAction SilentlyContinue
  return
}

Write-Host "Step 1/2: copying files (enter the wazuh-user password)" -ForegroundColor Cyan
& scp -r $tmp "${Target}:/tmp/"
if ($LASTEXITCODE -ne 0) { throw 'scp failed' }
Remove-Item $tmp -Recurse -Force

$flag = if ($Mode -eq 'poll') { ' --poll' } else { '' }
Write-Host "Step 2/2: installing in $Mode mode (enter the password again)" -ForegroundColor Cyan
& ssh -t $Target "sudo bash /tmp/soc-isolation/install-isolation-wazuh.sh$flag; rm -rf /tmp/soc-isolation"
