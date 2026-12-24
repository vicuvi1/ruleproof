<!-- Made by `ruleproof convert` from rules/, cases/, queries/ and results/. Do not edit by hand. -->
[RuleProof](../../README.md) / [All 16 rules](README.md)

# Service runs a shell

A Windows service is a background program that runs with the highest rights. Real services point to a program file. When a service points to a command prompt instead, somebody is using it to run commands.

| ATT&CK | Severity | First lab | Second lab | Alerts on normal machines |
|---|---|---|---|---|
| [T1543.003](https://attack.mitre.org/techniques/T1543/003/) Windows Service<br>[T1569.002](https://attack.mitre.org/techniques/T1569/002/) Service Execution | High | 4 recordings | 4 of 6 | 0 on seven machines |

## The alert

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/rules/service-runs-shell-dark.png">
  <img width="600" src="../images/rules/service-runs-shell-light.png" alt="Windows event 7045 from IEWIN7, with the parts that give the attack away marked in yellow. The same record is below as text.">
</picture>

System event 7045 records a new service, and Sysmon event 13 records its ImagePath in the registry. A shell or a named pipe in that path is the warning sign.

The service writes text into a named pipe. The attacker is listening on that pipe and borrows the identity of whoever connects, which is SYSTEM.

<details>
<summary>The same record as text</summary>

```
Channel      System
EventID      7045
Computer     IEWIN7
RecordID     10446
Time         2019-05-12T12:52:43.7025780Z
ServiceName  WinPwnage
ImagePath    %COMSPEC% /c ping -n 1 127.0.0.1 >nul && echo 'WinPwnage' > \\.\pipe\WinPwnagePipe
AccountName  LocalSystem
```

From `System_7045_namedpipe_privesc.evtx`.

</details>

## What to do first

1. Decode the command if it contains -enc. That is Base64 text.
2. Find who created the service and which computer they logged on from.
3. Check for the same service name on other hosts, which shows spreading.
4. If a pipe is involved, look for the process that listens on it.

## How an attacker avoids it

- Install a normal program file as the service, as PsExec and Covenant do.
- Change an existing service while Sysmon is not running.
- Hide the command inside a script file that the service starts.

## The rule

```yaml
logsource:
  product: windows
detection:
  selection_installed:
    Channel: 'System'
    EventID: 7045
    ImagePath|contains:
      - 'cmd.exe'
      - '%COMSPEC%'
      - 'powershell'
      - '\\\\.\\pipe\\'
  selection_registry:
    Channel: 'Microsoft-Windows-Sysmon/Operational'
    EventID: 13
    TargetObject|endswith: '\ImagePath'
    Details|contains:
      - 'cmd.exe'
      - '%COMSPEC%'
      - 'powershell'
      - '\\\\.\\pipe\\'
  condition: 1 of selection_*
```

[Open the full rule](../../rules/service-runs-shell.yml)

The first draft looked for 'cmd' and 'powershell' in event 7045. It missed this example because the command is written as %COMSPEC%, a variable that means cmd.exe. The final rule adds that, named pipes and the registry view of the same action.

Two log sources are better than one. Two of the attacks were recorded only by Sysmon and three only by the System log.

<details>
<summary>The first draft</summary>

```yaml
logsource:
  product: windows
  service: system
detection:
  selection:
    EventID: 7045
    ImagePath|contains:
      - 'cmd'
      - 'powershell'
  condition: selection
```

</details>

## Results

| Normal machine | Used for | Events checked | Alerts |
|---|---|---:|---:|
| Windows 10 | tuning | 216,167 | 0 |
| Server 2022, domain controller | tuning | 104,552 | 0 |
| Server 2022 | tuning | 66,645 | 0 |
| Windows 7 | the locked test | 10,963 | 0 |
| Windows 11 | the locked test | 473,910 | 0 |
| Windows 11, from 2023 | the locked test | 175,460 | 0 |
| Server 2022 on Azure | the locked test | 104,047 | 0 |

**Found in the first lab**

- `LM_Remote_Service02_7045.evtx`, records 4480, 4482
- `LM_sysmon_psexec_smb_meterpreter.evtx`, record 9806. Metasploit PsExec.
- `System_7045_namedpipe_privesc.evtx`, record 10446
- `sysmon_13_1_meterpreter_getsystem_NamedPipeImpersonation.evtx`, record 8574. Meterpreter getsystem.

**Found in the second lab**

- Empire Invoke PsExec
- Empire Invoke SMBExec
- Service Modification Fax
- APT Simulator Cobalt Strike

**Not found, and why**

- Covenant SharpSC Create: The service runs an attacker program directly, with no shell.
- Psexec Reg LSA Secrets Dump: The genuine PsExec service, which is a program file.
- `persist_valid_account_guest_rid_hijack.evtx`: The real PsExec service. It is a program file, not a shell.
- `apt10_jjs_sideloading_prochollowing_persist_as_service_sysmon_1_7_8_13.evtx`: The service starts a normal-looking program from a user folder.

## In your SIEM

<details>
<summary>Elasticsearch, tested on 339,711 events</summary>

```lucene
(winlog.channel:System AND event.code:7045 AND (winlog.event_data.ImagePath:(*cmd.exe* OR *%COMSPEC%* OR *powershell* OR *\\\\.\\pipe\\*))) OR (winlog.channel:Microsoft\-Windows\-Sysmon\/Operational AND event.code:13 AND registry.path:*\\ImagePath AND (registry.data.strings:(*cmd.exe* OR *%COMSPEC%* OR *powershell* OR *\\\\.\\pipe\\*)))
```

</details>

<details>
<summary>Splunk, converted but not run</summary>

```spl
(Channel="System" EventCode=7045 (ImagePath IN ("*cmd.exe*", "*%COMSPEC%*", "*powershell*", "*\\\\.\\pipe\\*"))) OR (Channel="Microsoft-Windows-Sysmon/Operational" EventCode=13 TargetObject="*\\ImagePath" (Details IN ("*cmd.exe*", "*%COMSPEC%*", "*powershell*", "*\\\\.\\pipe\\*")))
```

</details>

<details>
<summary>Microsoft Sentinel, converted but not run</summary>

```kusto
Event
| where EventLog in ("Microsoft-Windows-Sysmon/Operational", "System")
| extend ImagePath = extract(@'<Data Name="ImagePath">([^<]*)</Data>', 1, EventData)
| extend TargetObject = extract(@'<Data Name="TargetObject">([^<]*)</Data>', 1, EventData)
| extend Details = extract(@'<Data Name="Details">([^<]*)</Data>', 1, EventData)
| where (EventLog =~ "System" and EventID == 7045 and (ImagePath contains "cmd.exe" or ImagePath contains "%COMSPEC%" or ImagePath contains "powershell" or ImagePath contains "\\\\.\\pipe\\")) or (EventLog =~ "Microsoft-Windows-Sysmon/Operational" and EventID == 13 and TargetObject endswith "\\ImagePath" and (Details contains "cmd.exe" or Details contains "%COMSPEC%" or Details contains "powershell" or Details contains "\\\\.\\pipe\\"))
```

</details>

---

Previous: [windir override](user-environment-hijack.md). Next: [WMI persistence](wmi-event-subscription.md).
