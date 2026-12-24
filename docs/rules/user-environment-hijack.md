<!-- Made by `ruleproof convert` from rules/, cases/, queries/ and results/. Do not edit by hand. -->
[RuleProof](../../README.md) / [All 16 rules](README.md)

# windir override

Some scheduled tasks that run as administrator find their program through the variable %windir%. If a user sets their own windir, the task looks where the attacker wants.

| ATT&CK | Severity | First lab | Second lab | Alerts on normal machines |
|---|---|---|---|---|
| [T1548.002](https://attack.mitre.org/techniques/T1548/002/) Bypass User Account Control<br>[T1574.007](https://attack.mitre.org/techniques/T1574/007/) Path Interception by PATH Environment Variable | High | 4 recordings | no attack to test | 0 on seven machines |

## The alert

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/rules/user-environment-hijack-dark.png">
  <img width="600" src="../images/rules/user-environment-hijack-light.png" alt="Windows event 13 from MSEDGEWIN10, with the parts that give the attack away marked in yellow. The same record is below as text.">
</picture>

Sysmon event 13, with a value named windir or SystemRoot written under a user's Environment key. Windows sets these once for the whole machine, so a per-user copy is very unusual.

windir now holds the path of cmd.exe. The next elevated task that uses %windir% will start a command prompt.

<details>
<summary>The same record as text</summary>

```
Channel       Microsoft-Windows-Sysmon/Operational
EventID       13
Computer      MSEDGEWIN10
RecordID      5132
Time          2019-08-03T09:46:48.7263047Z
Image         C:\Windows\explorer.exe
TargetObject  HKU\S-1-5-21-3461203602-4096304019-2269080069-1000\Environment\windir
Details       "C:\Windows\system32\cmd.exe"
```

From `Sysmon_UACME_34.evtx`.

</details>

## What to do first

1. Read the new value. Any path that is not C:\\Windows is suspicious.
2. Check which scheduled task or program ran next with High integrity.
3. Delete the value after saving it, because it can also break normal programs for that user.

## How an attacker avoids it

- Hijack a different variable that an elevated program uses.
- Set the variable only inside a process, so the registry never changes.

## The rule

```yaml
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|startswith: 'HKU\'
    TargetObject|endswith:
      - 'Environment\windir'
      - 'Environment\SystemRoot'
  condition: selection
```

[Open the full rule](../../rules/user-environment-hijack.yml)

The first draft matched every environment variable and raised 43 false alerts, mostly from startup and from Java and OneDrive installers. Only two variable names matter, so the final rule names them.

Being more specific also fixed a miss. The draft looked for '\\Environment\\', but one attack used 'Volatile Environment', which has a space before the word instead of a backslash.

<details>
<summary>The first draft</summary>

```yaml
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|contains: '\Environment\'
  condition: selection
```

</details>

## Results

| Normal machine | Used for | Events checked | Alerts |
|---|---|---:|---:|
| Windows 10 | tuning | 216,136 | 0 |
| Server 2022, domain controller | tuning | 104,542 | 0 |
| Server 2022 | tuning | 66,628 | 0 |
| Windows 7 | the locked test | 10,929 | 0 |
| Windows 11 | the locked test | 473,881 | 0 |
| Windows 11, from 2023 | the locked test | 175,364 | 0 |
| Server 2022 on Azure | the locked test | 104,031 | 0 |

**Found in the first lab**

- `Sysmon_UACME_34.evtx`, record 5132
- `Sysmon_uacme_58.evtx`, record 143174
- `sysmon_13_1_12_11_perfmonUACBypass.evtx`, record 15635. Missed by the first draft.
- `sysmon_uacbypass_CDSSync_schtask_hijack_byeintegrity5.evtx`, record 2362767

**Found in the second lab**

The unseen lab has no recording of this method.

**Not found, and why**

- `PanacheSysmon_vs_AtomicRedTeam01.evtx`: UserInitMprLogonScript in the same key is a persistence method. It is out of scope here, although the first draft matched it.

## In your SIEM

<details>
<summary>Elasticsearch, tested on 339,711 events</summary>

```lucene
winlog.channel:Microsoft\-Windows\-Sysmon\/Operational AND (event.code:13 AND (registry.path:HKU\\* AND (registry.path:(*Environment\\windir OR *Environment\\SystemRoot))))
```

</details>

<details>
<summary>Splunk, converted but not run</summary>

```spl
source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=13 TargetObject="HKU\\*" (TargetObject IN ("*Environment\\windir", "*Environment\\SystemRoot"))
```

</details>

<details>
<summary>Microsoft Sentinel, converted but not run</summary>

```kusto
Event
| where EventLog in ("Microsoft-Windows-Sysmon/Operational")
| extend TargetObject = extract(@'<Data Name="TargetObject">([^<]*)</Data>', 1, EventData)
| where EventLog =~ "Microsoft-Windows-Sysmon/Operational" and (EventID == 13 and (TargetObject startswith "HKU\\" and (TargetObject endswith "Environment\\windir" or TargetObject endswith "Environment\\SystemRoot")))
```

</details>

---

Previous: [UAC bypass via registry](uac-bypass-registry-hijack.md). Next: [Service runs a shell](service-runs-shell.md).
