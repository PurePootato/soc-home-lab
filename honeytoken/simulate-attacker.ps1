<#
  SOC lab - stage 5: simulate an attacker who found %USERPROFILE%\.aws\credentials and tries the key.
  Does what an intruder runs first: "who am I" (sts GetCallerIdentity) and "list users" (iam ListUsers).
  Pure PowerShell (AWS Signature V4 by hand), no AWS CLI needed. The key is a Canarytokens decoy with no
  permissions in an AWS account owned by Thinkst, so the calls can do nothing except trigger the alert.
    powershell -ExecutionPolicy Bypass -File \\VBoxSvr\soc-lab\honeytoken\simulate-attacker.ps1
#>
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$file = Join-Path $env:USERPROFILE '.aws\credentials'
$text = Get-Content -Raw $file
$akid = [regex]::Match($text, 'aws_access_key_id\s*=\s*(\S+)').Groups[1].Value
$secret = [regex]::Match($text, 'aws_secret_access_key\s*=\s*(\S+)').Groups[1].Value
if (-not $akid -or -not $secret) { throw "no key in $file" }
Write-Host "[attacker] found AWS key AKIA**** (hidden) in $file"

function Get-Sha256Hex([string]$s) {
  $h = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($s))
  -join ($h | ForEach-Object { $_.ToString('x2') })
}
function Get-Hmac([byte[]]$key, [string]$msg) {
  $m = New-Object Security.Cryptography.HMACSHA256 (, $key)
  $m.ComputeHash([Text.Encoding]::UTF8.GetBytes($msg))
}

function Invoke-AwsQuery([string]$service, [string]$hostName, [string]$body) {
  $region = 'us-east-1'
  $now = (Get-Date).ToUniversalTime()
  $amzDate = $now.ToString('yyyyMMddTHHmmssZ'); $day = $now.ToString('yyyyMMdd')
  $ct = 'application/x-www-form-urlencoded; charset=utf-8'
  $canonical = "POST`n/`n`ncontent-type:$ct`nhost:$hostName`nx-amz-date:$amzDate`n`ncontent-type;host;x-amz-date`n$(Get-Sha256Hex $body)"
  $scope = "$day/$region/$service/aws4_request"
  $toSign = "AWS4-HMAC-SHA256`n$amzDate`n$scope`n$(Get-Sha256Hex $canonical)"
  $k = Get-Hmac ([Text.Encoding]::UTF8.GetBytes("AWS4$secret")) $day
  $k = Get-Hmac $k $region; $k = Get-Hmac $k $service; $k = Get-Hmac $k 'aws4_request'
  $sig = -join ((Get-Hmac $k $toSign) | ForEach-Object { $_.ToString('x2') })
  $headers = @{
    'X-Amz-Date'    = $amzDate
    'Authorization' = "AWS4-HMAC-SHA256 Credential=$akid/$scope, SignedHeaders=content-type;host;x-amz-date, Signature=$sig"
  }
  try {
    $r = Invoke-WebRequest -UseBasicParsing -Method Post -Uri "https://$hostName/" -Headers $headers -ContentType $ct -Body $body `
      -UserAgent 'aws-cli/2.17.0 Python/3.11.8 Windows/10 exe/AMD64 (SOC lab simulated attacker)'
    return "HTTP $($r.StatusCode)"
  } catch {
    $resp = $_.Exception.Response
    if ($resp) {
      $code = ''
      try { $code = [regex]::Match((New-Object IO.StreamReader $resp.GetResponseStream()).ReadToEnd(), '<Code>([^<]+)</Code>').Groups[1].Value } catch { }
      return "HTTP $([int]$resp.StatusCode) $code"
    }
    return "error: $($_.Exception.Message)"
  }
}

Write-Host "[attacker] sts GetCallerIdentity -> $(Invoke-AwsQuery 'sts' 'sts.amazonaws.com' 'Action=GetCallerIdentity&Version=2011-06-15')"
Write-Host "[attacker] iam ListUsers        -> $(Invoke-AwsQuery 'iam' 'iam.amazonaws.com' 'Action=ListUsers&Version=2010-05-08')"
Write-Host ''
Write-Host 'Done. Canarytokens alerts after AWS delivers the CloudTrail event: usually 2-15 minutes.'
Write-Host 'ATTACK-SIMULATED'
