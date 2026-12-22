# False-Positive Tuning

I ran five normal admin actions on the workstation. None of them should raise an alert of level 10 or higher. Two rules did, and I fixed both.

| | Before | After |
|---|---|---|
| Logon task that opens Notepad | ❌ Level 10 | ✅ No alert |
| Any PowerShell script | ❌ Level 15 | ✅ No alert |

## Fix 1: Scheduled task at logon (rule 100200)

- **Problem:** a task that opens Notepad at logon raised a persistence alert.
- **Cause:** the rule matched every task that runs at logon.
- **Fix:** the task must also start a shell or script host, such as `cmd`, `powershell` or `mshta`.
- **Check:** the Atomic Red Team persistence test is still detected.

## Fix 2: PowerShell test file (stock rule 92213)

- **Problem:** every PowerShell script raised a level 15 malware alert.
- **Cause:** PowerShell writes a small test file, `__PSScriptPolicyTest_….ps1`, to the Temp folder each time it runs a script.
- **Fix:** rule 100900 ignores only this file name, and only when PowerShell writes it.
- **Scope:** the stock rule still covers every other file name.

## Actions tested

| Normal action | Result after tuning |
|---|---|
| `ipconfig` and `hostname` | Level 5 only |
| Daily cleanup task at 03:00 | No alert |
| Logon task that opens Notepad | No alert |
| Normal PowerShell command | No alert |
| New user without admin rights | Level 8 only |

Test script: [`false-positive-check.ps1`](false-positive-check.ps1)
