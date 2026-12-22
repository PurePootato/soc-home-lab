@echo off
rem Wazuh active response "soc-isolate": cut the endpoint off the network except the Wazuh manager.
rem The Wazuh agent is 32-bit: use Sysnative to start the 64-bit PowerShell (msg.exe exists only in 64-bit System32).
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0soc-isolate.ps1" -Mode isolate
exit /b 0
