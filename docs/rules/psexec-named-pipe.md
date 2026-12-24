<!-- Made by `ruleproof convert` from rules/, cases/, queries/ and results/. Do not edit by hand. -->
[RuleProof](../../README.md) / [All 16 rules](README.md)

# PsExec, even when renamed

PsExec is a Microsoft tool that runs commands on another computer. Attackers like it because it is signed and often allowed, and they rename it so that a search for its name finds nothing.

| ATT&CK | Severity | First lab | Second lab | Alerts on normal machines |
|---|---|---|---|---|
| [T1021.002](https://attack.mitre.org/techniques/T1021/002/) SMB/Windows Admin Shares<br>[T1569.002](https://attack.mitre.org/techniques/T1569/002/) Service Execution | Medium | 2 recordings | 1 of 1 | 0 on seven machines |

> [!NOTE]
> Written in round two, after the locked test. All seven normal machines were used to tune it, so its alert count is not a test on new machines.

## The alert

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/rules/psexec-named-pipe-dark.png">
  <img width="600" src="../images/rules/psexec-named-pipe-light.png" alt="Windows event 17 from MSEDGEWIN10, with the parts that give the attack away marked in yellow. The same record is below as text.">
</picture>

PsExec sends input and output through three named pipes, a way for programs to talk to each other. Sysmon event 17 records them. Renaming the tool changes the start of the pipe name, but not the endings -stdin, -stdout and -stderr.

Someone renamed the PsExec service to svchost, a normal Windows name. The pipe still ends in -stdin.

<details>
<summary>The same record as text</summary>

```
Channel    Microsoft-Windows-Sysmon/Operational
EventID    17
Computer   MSEDGEWIN10
RecordID   409647
Time       2020-09-27T13:42:01.0926648Z
Image      C:\Windows\svchost.exe
PipeName   \svchost-MSEDGEWIN10-8116-stdin
ProcessId  1120
```

From `DE_renamed_psexec_service_sysmon_17_18.evtx`.

</details>

## What to do first

1. Which program made the pipe? A svchost.exe directly in C:\\Windows is a lie, because the real one is in System32.
2. Find the network logon (event 4624, type 3) in the same second. It gives the account and the source address.
3. Ask whether that administrator was working on this host. If the service was renamed, assume an attack.
4. Read the commands that the service started.
5. Check whether the same source reached other machines.

## How an attacker avoids it

- Use another tool, such as Impacket, which has its own pipe names.
- Change the pipe names in an open source copy of the tool.
- Use remote desktop, WinRM or scheduled tasks instead.

## The rule

```yaml
logsource:
    product: windows
    category: pipe_created
detection:
    default_name:
        PipeName|startswith: '\PSEXESVC'
    renamed_service:
        PipeName|endswith:
            - '-stdin'
            - '-stdout'
            - '-stderr'
    condition: default_name or renamed_service
```

[Open the full rule](../../rules/next/psexec-named-pipe.yml)

The first draft only looked for the default name. It was silent on normal machines, but it missed the renamed copy completely. Here tuning did not mean less noise, it meant finding one more attack.

Zero false alerts needs a warning. Nobody used PsExec on these seven machines. In a company where administrators use it every day, this rule alerts every day.

<details>
<summary>The first draft</summary>

```yaml
logsource:
    product: windows
    category: pipe_created
detection:
    selection:
        PipeName|contains: 'psexe'
    condition: selection
```

</details>

## Results

| Normal machine | Used for | Events checked | Alerts |
|---|---|---:|---:|
| Windows 10 | tuning | 4,736 | 0 |
| Server 2022, domain controller | tuning | 7,120 | 0 |
| Server 2022 | tuning | 2,284 | 0 |
| Windows 7 | tuning | 0 | no logs |
| Windows 11 | tuning | 7,051 | 0 |
| Windows 11, from 2023 | tuning | 23,956 | 0 |
| Server 2022 on Azure | tuning | 4,915 | 0 |

**Found in the first lab**

- `DE_renamed_psexec_service_sysmon_17_18.evtx`, records 409647, 409648, 409649, 409650, 409651, 409652
- `sysmon_privesc_psexec_dwell.evtx`, records 549481, 549483, 549486

**Found in the second lab**

- Psexec Reg LSA Secrets Dump

## In your SIEM

<details>
<summary>Elasticsearch, tested on 339,711 events</summary>

```lucene
winlog.channel:Microsoft\-Windows\-Sysmon\/Operational AND ((event.code:(17 OR 18)) AND (file.name:\\PSEXESVC* OR (file.name:(*\-stdin OR *\-stdout OR *\-stderr))))
```

</details>

<details>
<summary>Splunk, converted but not run</summary>

```spl
source="WinEventLog:Microsoft-Windows-Sysmon/Operational" (EventCode IN (17, 18)) (PipeName="\\PSEXESVC*" OR PipeName IN ("*-stdin", "*-stdout", "*-stderr"))
```

</details>

<details>
<summary>Microsoft Sentinel, converted but not run</summary>

```kusto
Event
| where EventLog in ("Microsoft-Windows-Sysmon/Operational")
| extend PipeName = extract(@'<Data Name="PipeName">([^<]*)</Data>', 1, EventData)
| where EventLog =~ "Microsoft-Windows-Sysmon/Operational" and ((EventID in (17, 18)) and (PipeName startswith "\\PSEXESVC" or (PipeName endswith "-stdin" or PipeName endswith "-stdout" or PipeName endswith "-stderr")))
```

</details>

---

Previous: [Suspicious scheduled task](scheduled-task-creation.md). Next: [BITS job starts a program](bits-job-persistence.md).
