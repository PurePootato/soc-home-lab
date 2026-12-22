# SOC Home Lab

I ran an attack on a Windows 11 machine in my home lab, detected it in Wazuh and isolated the host.

[![Watch the 2:32 video](media/video-cover.jpg)](https://purepootato.github.io/#lab)

| Result | |
|---|---|
| Alert → host isolated | **64.5 s** |
| Alerts from my custom rules | **24**, grouped into **1 case** |
| MITRE ATT&CK techniques | **9** |

![How the lab works](media/architecture.jpg)

**Tools:** Wazuh, Sysmon, Tines, Telegram, Atomic Red Team, Canarytokens

## Details

- [Incident report (PDF)](reports/SOC-Home-Lab-Ticket.pdf)
- [Detection rules](detections/README.md)
- [False-positive tuning](detections/false-positive-tuning.md)

Alexander Isoev, SOC Analyst · [Portfolio](https://purepootato.github.io) · [LinkedIn](https://www.linkedin.com/in/alexanderisoev)
