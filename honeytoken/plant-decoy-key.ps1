<#
  SOC lab - stage 5: plant the decoy AWS key (Canarytokens) where a real developer would leave one.
  Run inside the Windows victim as the normal user (no admin needed):
    powershell -ExecutionPolicy Bypass -File \\VBoxSvr\soc-lab\honeytoken\plant-decoy-key.ps1
  Result: %USERPROFILE%\.aws\credentials holds the decoy key (an existing file is backed up first).
#>
$ErrorActionPreference = 'Stop'
$src = Join-Path $PSScriptRoot 'decoy-aws-credentials'
if (-not (Test-Path $src)) { throw "missing $src" }
$dir = Join-Path $env:USERPROFILE '.aws'
New-Item -ItemType Directory -Force $dir | Out-Null
$dst = Join-Path $dir 'credentials'
if ((Test-Path $dst) -and ((Get-Content -Raw $dst) -ne (Get-Content -Raw $src))) {
  Copy-Item $dst "$dst.bak-$(Get-Date -Format yyyyMMddHHmmss)"
}
Copy-Item $src $dst -Force
# Make it look old and forgotten, like a real leftover.
(Get-Item $dst).LastWriteTime = (Get-Date).AddMonths(-7)
"[default]`r`nregion = us-east-1`r`noutput = json" | Set-Content -Encoding ascii (Join-Path $dir 'config')
Write-Host "Decoy key planted: $dst"
Write-Host 'PLANT-OK'
