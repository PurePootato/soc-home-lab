# How to build this lab

You need two VMs on a host-only network (Wazuh manager and Windows 11 evaluation), a free Tines account and a Canarytokens AWS key.

1. Install Wazuh on the first VM and run [`windows-victim-setup.ps1`](windows-victim-setup.ps1) on the second.
2. Copy the [rules](../detections/wazuh) to `/var/ossec/etc/rules/` and restart the manager.
3. Generate the two Tines stories with the scripts in [`playbooks`](../playbooks) and import them.
4. Copy `response/wazuh/lab.env.example` to `lab.env`, fill it in, then run [`deploy-to-wazuh.ps1`](../response/deploy-to-wazuh.ps1).
5. Install the isolation scripts on the endpoint with [`install-isolation-ar.ps1`](../response/windows/install-isolation-ar.ps1) `-SelfTest`.

Two parts are configured by hand and are not in this repository: the Wazuh integration that sends alerts to the Tines webhook, and the Telegram message in Tines.

The scripts contain my lab's hostname and IP addresses. The hostname check stops the attack scripts from running on any other computer.

## Limits

- One endpoint and one simulated attacker. The timings show that the pipeline works; they are not a benchmark.
- The bridge uses a free Cloudflare quick tunnel, whose address changes on restart. Production needs a stable endpoint.
- Use it on isolated VMs only.
