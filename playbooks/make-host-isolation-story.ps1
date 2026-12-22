param([Parameter(Mandatory)][string]$Out, [string]$WebhookSecret = '', [string]$ResultSecret = '', [string]$StoryGuid = '')
# Builds the Tines "Host Isolation" story export (schema 31).
# Phase A: Wazuh alert -> normalize -> de-duplicate per host -> risk score -> analyst approval (Isolate / Dismiss).
# Phase B: approved jobs are read by the poller on the Wazuh server (Tines API, events of "Isolation approved" /
#          "Release approved"), which runs the Wazuh active response and posts the result back -> P1 ticket with timings.
function New-Guid32 { -join ((1..32) | ForEach-Object { '{0:x}' -f (Get-Random -Max 16) }) }
if (-not $WebhookSecret) { $WebhookSecret = New-Guid32 }
if (-not $ResultSecret) { $ResultSecret = New-Guid32 }
$origin = 'cloud:hostisolation'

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
function Trig($name, $desc, $rules, [int[]]$pos) {
  New-Agent 'Agents::TriggerAgent' $name $desc ([ordered]@{ rules = $rules }) $pos
}

$X = 600
$a = @()
# 0
$a += New-Agent 'Agents::WebhookAgent' 'Receive Wazuh alert' 'Entry point. Wazuh posts every lab alert of level 10+ (rule group soc_lab) here through the custom-tines integration.' ([ordered]@{ path = 'wazuh-alert'; secret = $WebhookSecret; verbs = 'post' }) @($X, 0)
# 1
$a += Xform 'Normalize alert' 'Flattens the Wazuh alert into the fields an analyst needs. Works with the raw alert or the integration wrapper (all_fields).' ([ordered]@{
  alert            = '=DEFAULT(receive_wazuh_alert.body.all_fields, receive_wazuh_alert.body)'
}) @($X, 90)
# 2
$a += Xform 'Extract fields' 'Who, what, where and which MITRE technique.' ([ordered]@{
  alert_id         = '<<normalize_alert.alert.id>>'
  alert_time       = '<<normalize_alert.alert.timestamp>>'
  agent_id         = '<<normalize_alert.alert.agent.id>>'
  agent_name       = '<<normalize_alert.alert.agent.name>>'
  agent_ip         = '<<normalize_alert.alert.agent.ip>>'
  rule_id          = '<<normalize_alert.alert.rule.id>>'
  rule_level       = '=normalize_alert.alert.rule.level'
  rule_description = '<<normalize_alert.alert.rule.description>>'
  rule_groups      = '=DEFAULT(normalize_alert.alert.rule.groups, [])'
  mitre_ids        = '=DEFAULT(normalize_alert.alert.rule.mitre.id, [])'
  mitre_tactics    = '=DEFAULT(normalize_alert.alert.rule.mitre.tactic, [])'
  process          = '=DEFAULT(normalize_alert.alert.data.win.eventdata.image, "")'
  command_line     = '=DEFAULT(normalize_alert.alert.data.win.eventdata.commandLine, "")'
  user             = '=DEFAULT(normalize_alert.alert.data.win.eventdata.user, "")'
}) @($X, 180)
# 3
$a += New-Agent 'Agents::EventTransformationAgent' 'One case per host per 5 minutes' 'An attack chain fires several high-risk rules within minutes. Only the first high-risk alert per host in 5 minutes asks the analyst. Runs after scoring, so a low-risk alert never hides a high-risk one.' ([ordered]@{ mode = 'deduplicate'; path = '<<extract_fields.agent_id>>'; period = '300' }) @(400, 505)
# 4
$a += Xform 'Calculate risk score' 'Rule level x5, plus weight for the attack stage: persistence means the intruder plans to stay (+20), recon means hands on keyboard (+10). 60+ asks the analyst to isolate.' ([ordered]@{
  score   = '=extract_fields.rule_level * 5 + IF(INCLUDES(extract_fields.mitre_tactics, "Persistence"), 20, 0) + IF(INCLUDES(extract_fields.mitre_tactics, "Discovery"), 10, 0)'
  summary = '<<extract_fields.rule_description>> | host <<extract_fields.agent_name>> (<<extract_fields.agent_ip>>) | MITRE <<JOIN(extract_fields.mitre_ids, ", ")>> | process <<extract_fields.process>>'
}) @($X, 360)
# 5-6
$a += Trig 'High risk (60+)' $null @([ordered]@{ type = 'field>=value'; value = '60'; path = '=calculate_risk_score.score' }) @(400, 460)
$a += Trig 'Lower risk (under 60)' $null @([ordered]@{ type = 'field<=value'; value = '59'; path = '=calculate_risk_score.score' }) @(800, 460)
# 7
$a += Xform 'Ask analyst: isolate host?' 'Human in the loop. Open isolate_url to approve network isolation, or dismiss_url to close as benign. The click makes this action emit an event with prompt.status.' ([ordered]@{
  case_id      = 'HOST-<<extract_fields.agent_name>>-<<extract_fields.alert_id>>'
  question     = 'Isolate <<extract_fields.agent_name>> (<<extract_fields.agent_ip>>) from the network? Risk score <<calculate_risk_score.score>>.'
  evidence     = '<<calculate_risk_score.summary>>'
  command_line = '<<extract_fields.command_line>>'
  isolate_url  = '<<PROMPT("isolate")>>'
  dismiss_url  = '<<PROMPT("dismiss")>>'
}) @(400, 550)
# 8
$a += Xform 'Create P3 ticket (monitor)' 'Below the isolation threshold: log a medium ticket for review.' ([ordered]@{
  ticket_id = 'HOST-<<extract_fields.agent_name>>-<<extract_fields.alert_id>>'; priority = 'P3 - Medium'; risk_score = '=calculate_risk_score.score'
  title = '<<extract_fields.rule_description>>'; evidence = '<<calculate_risk_score.summary>>'
  recommended_actions = @('Review the process tree in Wazuh (Sysmon events) for the host', 'Escalate to P1 if more activity follows')
}) @(800, 550)
# 9-10
$a += Trig 'Analyst chose isolate' $null @([ordered]@{ type = 'field==value'; value = 'isolate'; path = '<<ask_analyst_isolate_host.prompt.status>>' }) @(250, 650)
$a += Trig 'Analyst chose dismiss' $null @([ordered]@{ type = 'field==value'; value = 'dismiss'; path = '<<ask_analyst_isolate_host.prompt.status>>' }) @(550, 650)
# 11
$a += Xform 'Isolation approved' 'Phase B hands this job to the on-prem poller on the Wazuh server, which runs the soc-isolate active response on the agent.' ([ordered]@{
  job          = 'isolate'
  agent_id     = '<<extract_fields.agent_id>>'
  agent_name   = '<<extract_fields.agent_name>>'
  agent_ip     = '<<extract_fields.agent_ip>>'
  case_id      = 'HOST-<<extract_fields.agent_name>>-<<extract_fields.alert_id>>'
  alert_time   = '<<extract_fields.alert_time>>'
  approved_at  = '=DATE("now", "%Y-%m-%dT%H:%M:%S%z")'
}) @(250, 740)
# 12
$a += Xform 'Close as benign' 'Analyst dismissed: close the case with the reason.' ([ordered]@{
  ticket_id = 'HOST-<<extract_fields.agent_name>>-<<extract_fields.alert_id>>'; status = 'closed'; verdict = 'BENIGN (analyst dismissed)'
  evidence = '<<calculate_risk_score.summary>>'
}) @(550, 740)

# ---- Phase B: results coming back from the on-prem poller on the Wazuh server ----
$RX = 1150
# 13
$a += New-Agent 'Agents::WebhookAgent' 'Receive isolation result' 'The poller on the Wazuh server posts here after it ran the isolate or release active response on the agent. Carries the timings it measured.' ([ordered]@{ path = 'isolation-result'; secret = $ResultSecret; verbs = 'post' }) @($RX, 0)
# 14-15
$a += Trig 'Host isolated' $null @([ordered]@{ type = 'field==value'; value = 'isolate'; path = '<<receive_isolation_result.body.job>>' }) @(1000, 100)
$a += Trig 'Host released' $null @([ordered]@{ type = 'field==value'; value = 'release'; path = '<<receive_isolation_result.body.job>>' }) @(1300, 100)
# 16
$a += Xform 'P1 incident ticket: host contained' 'Incident record with the containment timeline. Open release_url once the host is cleaned to put it back on the network.' ([ordered]@{
  ticket_id              = '<<receive_isolation_result.body.case_id>>'
  priority               = 'P1 - High'
  status                 = '=IF(receive_isolation_result.body.status = "ok", "contained", "containment FAILED - isolate manually")'
  host                   = '<<receive_isolation_result.body.agent_name>> (agent <<receive_isolation_result.body.agent_id>>, <<receive_isolation_result.body.agent_ip>>)'
  timeline               = [ordered]@{
    alert_raised_utc      = '<<receive_isolation_result.body.alert_time>>'
    analyst_approved_utc  = '<<receive_isolation_result.body.approved_at>>'
    host_isolated_utc     = '<<receive_isolation_result.body.executed_at>>'
  }
  metrics                = [ordered]@{
    seconds_alert_to_approval    = '=receive_isolation_result.body.seconds_alert_to_approval'
    seconds_approval_to_isolated = '=receive_isolation_result.body.seconds_approval_to_executed'
    seconds_alert_to_isolated    = '=receive_isolation_result.body.seconds_alert_to_executed'
  }
  containment            = 'Windows Firewall: all inbound and outbound traffic blocked except the Wazuh manager, so the SOC keeps visibility.'
  next_steps             = @('Collect triage data through Wazuh (Sysmon process tree, scheduled tasks)', 'Remove the persistence / reset the user password', 'Open release_url to reconnect the host')
  release_url            = '<<PROMPT("release")>>'
}) @(1000, 200)
# 17
$a += Trig 'Analyst chose release' $null @([ordered]@{ type = 'field==value'; value = 'release'; path = '<<p1_incident_ticket_host_contained.prompt.status>>' }) @(1000, 300)
# 18
$a += Xform 'Release approved' 'The poller picks this job up and runs the soc-release active response, which restores the firewall.' ([ordered]@{
  job          = 'release'
  agent_id     = '<<receive_isolation_result.body.agent_id>>'
  agent_name   = '<<receive_isolation_result.body.agent_name>>'
  agent_ip     = '<<receive_isolation_result.body.agent_ip>>'
  case_id      = '<<receive_isolation_result.body.case_id>>'
  alert_time   = '<<receive_isolation_result.body.alert_time>>'
  approved_at  = '=DATE("now", "%Y-%m-%dT%H:%M:%S%z")'
}) @(1000, 400)
# 19
$a += Xform 'Close case: host released' 'Host is back on the network; the case is closed.' ([ordered]@{
  ticket_id = '<<receive_isolation_result.body.case_id>>'
  status    = '=IF(receive_isolation_result.body.status = "ok", "closed - host released", "release FAILED - check the agent")'
  released_at_utc = '<<receive_isolation_result.body.executed_at>>'
}) @(1300, 200)

# 20-21 Push delivery (Community Edition has no API keys): send the job to the lab receiver through the
# Cloudflare quick tunnel. Resource soc_lab_tunnel_url = current tunnel URL, credential soc_lab_token = shared token.
function Send-Job($name, $src, [int[]]$pos) {
  New-Agent 'Agents::HTTPRequestAgent' $name 'Delivers the approved job to the receiver on the Wazuh server (Cloudflare tunnel). The receiver answers 202 and later posts the result to "Receive isolation result".' ([ordered]@{
    url = '<<RESOURCE.soc_lab_tunnel_url>>/job'; content_type = 'json'; method = 'post'
    headers = [ordered]@{ 'X-SOC-Token' = '<<CREDENTIAL.soc_lab_token>>' }
    payload = [ordered]@{
      job = "<<$src.job>>"; agent_id = "<<$src.agent_id>>"; agent_name = "<<$src.agent_name>>"; agent_ip = "<<$src.agent_ip>>"
      case_id = "<<$src.case_id>>"; alert_time = "<<$src.alert_time>>"; approved_at = "<<$src.approved_at>>"
    }
  }) $pos
}
$a += Send-Job 'Send isolate job to lab' 'isolation_approved' @(250, 830)
$a += Send-Job 'Send release job to lab' 'release_approved' @(1000, 500)

$links = @(
  @(0,1), @(1,2), @(2,4), @(4,5), @(4,6), @(5,3), @(3,7), @(6,8), @(7,9), @(7,10), @(9,11), @(10,12),
  @(13,14), @(13,15), @(14,16), @(16,17), @(17,18), @(15,19), @(11,20), @(18,21)
) | ForEach-Object { [ordered]@{ source = $_[0]; receiver = $_[1] } }

$layout = [ordered]@{}
foreach ($ag in $a) { $layout[$ag.guid] = $ag._pos; $ag.Remove('_pos') }

$story = [ordered]@{
  schema_version = 31; standard_lib_version = 112; action_runtime_version = 99
  name = 'Host Isolation'
  description = 'Wazuh alert -> de-duplicate per host -> risk score -> analyst approval -> network isolation of the endpoint via Wazuh active response -> ticket with time-to-isolate.'
  guid = $(if ($StoryGuid) { $StoryGuid } else { New-Guid32 }); slug = 'host_isolation'
  agents = $a; diagram_notes = @(); links = @($links)
  diagram_layout = ($layout | ConvertTo-Json -Compress)
  story_library_metadata = @{}; monitor_failures = $false; synchronous_webhooks_enabled = $false
  integrations = @(); sections = @(); parent_only_send_to_story = $false
  send_to_story_timeout_enabled = $false; send_to_story_timeout_duration_seconds = $null
  keep_events_for = 604800; reporting_status = $true; send_to_story_enabled = $false
  entry_agent_guid = $null; exit_agent_guids = @(); api_entry_action_guids = @(); api_exit_action_guids = @()
  send_to_story_access = $null; send_to_story_access_source = 0; send_to_story_skill_use_requires_confirmation = $true
  pages = @(); tags = @(); time_saved_unit = 'minutes'; time_saved_value = 20
  origin_story_identifier = $origin; recipients = @(); integration_product = $null; integration_vendor = $null
  llm_product_instructions = ''; start_reference = $null; app_endpoints = @(); send_to_stories = @()
  exported_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); icon = ':shield:'
}
$json = $story | ConvertTo-Json -Depth 20
[IO.File]::WriteAllText($Out, $json, (New-Object Text.UTF8Encoding $false))
"wrote $Out ($((Get-Item $Out).Length) bytes), $($a.Count) actions, $(@($links).Count) links, webhook secret $WebhookSecret, result secret $ResultSecret"
