# Detection Rules

Custom Wazuh rules, mapped to MITRE ATT&CK. Alerts of level 10 or higher open a case.

| Attack stage | What the rule detects | Level | Rule | ATT&CK |
|---|---|---|---|---|
| **Discovery** | One discovery command | 5 | 100100 | T1082, T1033, T1016, T1087 |
| | 4 or more discovery commands in 2 minutes | **12** | 100110 | T1082, T1033, T1016 |
| **Persistence** | Logon or startup task that runs a shell (command) | **10** | 100200 | T1053.005 |
| | The same task in Security event 4698 | **10** | 100201 | T1053.005 |
| **Execution** | Encoded PowerShell command | **10** | 100410 | T1059.001, T1027 |
| | Encoded PowerShell started by PowerShell | **12** | 100411 | T1059.001, T1027 |
| **Accounts** | New local user | 8 | 100420 | T1136.001 |
| | User added to Administrators | **11** | 100421 | T1098 |
| | New user made administrator within 5 minutes | **13** | 100422 | T1136.001, T1098 |
| **Credentials** | Access to LSASS memory | **13** | 100400 | T1003.001 |

Rule 100400 has not fired in this lab, because Windows 11 blocked the test before it reached LSASS.

![Seven Wazuh alerts of level 10 or higher from one attack](../media/wazuh-alerts.jpg)

- [Rule files](wazuh)
- [False-positive tuning](false-positive-tuning.md)
