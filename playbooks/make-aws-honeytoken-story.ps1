param([Parameter(Mandatory)][string]$Out, [string]$WebhookSecret = '', [string]$StoryGuid = '', [string]$HostIsolationWebhook = '')
# Builds the Tines "AWS Honeytoken" story export (schema 31).
# A decoy AWS access key from Canarytokens (canarytokens.org, Thinkst) is planted on the Windows victim in
# C:\Users\Analyst\.aws\credentials. When anyone uses it, Canarytokens posts an alert to this webhook.
# Flow: alert -> one case per token per 15 min -> P1 ticket (attacker IP, tool, API call) -> hand the endpoint the
#       key was stolen from to the "Host Isolation" story (same alert shape as Wazuh) -> analyst approves isolation.
# No AWS account is needed: the decoy key belongs to Canarytokens.
function New-Guid32 { -join ((1..32) | ForEach-Object { '{0:x}' -f (Get-Random -Max 16) }) }
if (-not $WebhookSecret) { $WebhookSecret = New-Guid32 }
if (-not $HostIsolationWebhook) { throw 'pass -HostIsolationWebhook (the "Receive Wazuh alert" URL of the Host Isolation story)' }
$origin = 'cloud:awshoneytoken'

function New-Agent($type, $name, $desc, $options, [int[]]$pos) {
  [ordered]@{
    type = $type; name = $name; disabled = $false; description = $desc; guid = (New-Guid32)
    origin_story_identifier = $origin; options = $options
    reporting = [ordered]@{ time_saved_value = 0; time_saved_unit = 'minutes' }
    monitoring = [ordered]@{ monitor_all_events = $false; monitor_failures = $false; monitor_no_events_emitted = $null }
    template = [ordered]@{ created_from_template_guid = $null; created_from_template_version = $null; template_tags = @() }
    width = $null; schedule = $null; _pos = $pos
  }
}
function Xform($name, $desc, $payload, [int[]]$pos) {
  New-Agent 'Agents::EventTransformationAgent' $name $desc ([ordered]@{ mode = 'message_only'; loop = $false; payload = $payload }) $pos
}

$X = 600
$B = 'receive_canarytoken_alert.body'
$a = @()
# 0
$a += New-Agent 'Agents::WebhookAgent' 'Receive Canarytoken alert' 'Entry point. Canarytokens (AWS API key token) posts here when someone uses the decoy key planted on DESKTOP-4R9QOPD.' ([ordered]@{ path = 'canary-aws-key'; secret = $WebhookSecret; verbs = 'post' }) @($X, 0)
# 1
$a += Xform 'Extract alert fields' 'Who used the stolen key, from where, with which tool. The token memo says where the key was planted.' ([ordered]@{
  token        = "=DEFAULT($B.token, `"unknown`")"
  memo         = "=DEFAULT($B.memo, `"`")"
  channel      = "=DEFAULT($B.channel, `"`")"
  alert_time   = "=DEFAULT($B.time, DATE(`"now`", `"%Y-%m-%d %H:%M:%S (UTC)`"))"
  source_ip    = "=DEFAULT($B.src_ip, $B.additional_data.src_ip, `"unknown`")"
  user_agent   = "=DEFAULT($B.additional_data.useragent, $B.additional_data.user_agent, `"unknown`")"
  details      = "=DEFAULT($B.additional_data, {})"
  manage_url   = "=DEFAULT($B.manage_url, `"`")"
  planted_on   = [ordered]@{ agent_id = '001'; agent_name = 'DESKTOP-4R9QOPD'; agent_ip = '192.168.56.102'; path = 'C:\Users\Analyst\.aws\credentials' }
}) @($X, 90)
# 2
$a += New-Agent 'Agents::EventTransformationAgent' 'One case per token per 15 minutes' 'An attacker usually tries several calls in a row. Only the first alert per token in 15 minutes opens a case.' ([ordered]@{ mode = 'deduplicate'; path = '<<extract_alert_fields.token>>'; period = '900' }) @($X, 180)
# 3
$a += Xform 'P1 incident ticket: AWS key stolen' 'Incident record: the decoy key only existed on one endpoint, so that endpoint is compromised.' ([ordered]@{
  ticket_id   = 'AWSKEY-<<extract_alert_fields.planted_on.agent_name>>-<<DATE("now", "%Y%m%d%H%M%S")>>'
  priority    = 'P1 - High'
  title       = 'Decoy AWS access key used: credentials were stolen from <<extract_alert_fields.planted_on.agent_name>>'
  attacker    = [ordered]@{ source_ip = '<<extract_alert_fields.source_ip>>'; user_agent = '<<extract_alert_fields.user_agent>>'; details = '=extract_alert_fields.details' }
  stolen_from = '<<extract_alert_fields.planted_on.agent_name>> (<<extract_alert_fields.planted_on.agent_ip>>) <<extract_alert_fields.planted_on.path>>'
  key_used_at = '<<extract_alert_fields.alert_time>>'
  mitre       = @('T1552.001 Unsecured Credentials: Credentials In Files', 'T1078.004 Valid Accounts: Cloud Accounts')
  response    = 'Endpoint handed to the Host Isolation story: the analyst gets an isolate / dismiss prompt.'
  next_steps  = @(
    'Approve isolation of <<extract_alert_fields.planted_on.agent_name>> (Host Isolation story)',
    'Hunt for the initial access on the endpoint (phishing mail, Sysmon process tree in Wazuh)',
    'Block <<extract_alert_fields.source_ip>> and search all logs for it',
    'Rotate every real credential that was stored on the same endpoint'
  )
  token_manage_url = '<<extract_alert_fields.manage_url>>'
}) @($X, 270)
# 4 Same shape as a Wazuh alert, so the Host Isolation story scores it (level 13 x5 = 65 -> analyst prompt).
$a += New-Agent 'Agents::HTTPRequestAgent' 'Hand endpoint to Host Isolation' 'Posts a Wazuh-shaped alert for the endpoint the key was stolen from to the Host Isolation story, which asks the analyst to isolate it.' ([ordered]@{
  url = $HostIsolationWebhook; method = 'post'; content_type = 'json'
  payload = [ordered]@{
    id        = 'canary-<<DATE("now", "%s")>>'
    timestamp = '<<DATE("now", "%Y-%m-%dT%H:%M:%S.000+0000")>>'
    agent     = [ordered]@{ id = '<<extract_alert_fields.planted_on.agent_id>>'; name = '<<extract_alert_fields.planted_on.agent_name>>'; ip = '<<extract_alert_fields.planted_on.agent_ip>>' }
    rule      = [ordered]@{
      id = '100300'; level = 13
      description = 'SOC lab: decoy AWS key stolen from this host was used from <<extract_alert_fields.source_ip>>'
      groups = @('soc_lab', 'honeytoken')
      mitre = [ordered]@{ id = @('T1552.001', 'T1078.004'); tactic = @('Credential Access', 'Initial Access') }
    }
    data      = [ordered]@{ win = [ordered]@{ eventdata = [ordered]@{
      image = '<<extract_alert_fields.planted_on.path>>'
      commandLine = 'AWS API call with the decoy key from <<extract_alert_fields.source_ip>> (<<extract_alert_fields.user_agent>>)'
      user = 'Analyst'
    } } }
  }
}) @($X, 360)

$links = @(@(0,1), @(1,2), @(2,3), @(3,4)) | ForEach-Object { [ordered]@{ source = $_[0]; receiver = $_[1] } }

$layout = [ordered]@{}
foreach ($ag in $a) { $layout[$ag.guid] = $ag._pos; $ag.Remove('_pos') }

$story = [ordered]@{
  schema_version = 31; standard_lib_version = 112; action_runtime_version = 99
  name = 'AWS Honeytoken'
  description = 'Canarytokens decoy AWS key used -> P1 ticket with attacker IP and tool -> the endpoint the key was stolen from goes to Host Isolation.'
  guid = $(if ($StoryGuid) { $StoryGuid } else { New-Guid32 }); slug = 'aws_honeytoken'
  agents = $a; diagram_notes = @(); links = @($links)
  diagram_layout = ($layout | ConvertTo-Json -Compress)
  story_library_metadata = @{}; monitor_failures = $false; synchronous_webhooks_enabled = $false
  integrations = @(); sections = @(); parent_only_send_to_story = $false
  send_to_story_timeout_enabled = $false; send_to_story_timeout_duration_seconds = $null
  keep_events_for = 604800; reporting_status = $true; send_to_story_enabled = $false
  entry_agent_guid = $null; exit_agent_guids = @(); api_entry_action_guids = @(); api_exit_action_guids = @()
  send_to_story_access = $null; send_to_story_access_source = 0; send_to_story_skill_use_requires_confirmation = $true
  pages = @(); tags = @(); time_saved_unit = 'minutes'; time_saved_value = 15
  origin_story_identifier = $origin; recipients = @(); integration_product = $null; integration_vendor = $null
  llm_product_instructions = ''; start_reference = $null; app_endpoints = @(); send_to_stories = @()
  exported_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); icon = ':key:'
}
$json = $story | ConvertTo-Json -Depth 20
[IO.File]::WriteAllText($Out, $json, (New-Object Text.UTF8Encoding $false))
"wrote $Out ($((Get-Item $Out).Length) bytes), $($a.Count) actions, $(@($links).Count) links, webhook secret $WebhookSecret"
