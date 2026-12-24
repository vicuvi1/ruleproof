<!-- Made by `ruleproof convert` from rules/, cases/, queries/ and results/. Do not edit by hand. -->
[RuleProof](../../README.md) / [All 16 rules](README.md)

# Hidden local account

Computer accounts in Windows end with a dollar sign, and the 'net user' command leaves them out. An attacker can give a normal user account the same ending so it is easy to overlook.

| ATT&CK | Severity | First lab | Second lab | Alerts on normal machines |
|---|---|---|---|---|
| [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Local Account<br>[T1564.002](https://attack.mitre.org/techniques/T1564/002/) Hidden Users | High | 2 recordings | no attack to test | 0 on tuned machines, 1 on new ones |

## The alert

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/rules/hidden-local-account-dark.png">
  <img width="600" src="../images/rules/hidden-local-account-light.png" alt="Windows event 13 from MSEDGEWIN10, with the parts that give the attack away marked in yellow. The same record is below as text.">
</picture>

Security event 4720 is logged for new user accounts only. Real computer accounts use event 4741. A 4720 with a name ending in $ is therefore a contradiction. Sysmon event 13 shows the same thing in the registry.

An account called hideme0007$ was added to this computer.

<details>
<summary>The same record as text</summary>

```
Channel       Microsoft-Windows-Sysmon/Operational
EventID       13
Computer      MSEDGEWIN10
RecordID      596571
Time          2020-12-18T17:56:07.0178175Z
Image         C:\Windows\system32\lsass.exe
TargetObject  HKLM\SAM\SAM\Domains\Account\Users\Names\hideme0007$\(Default)
```

From `persistence_hidden_local_account_sysmon.evtx`.

</details>

## What to do first

1. Check the name against HomeGroupUser$ on Windows 7 and 8.
2. See who created it (SubjectUserName) and from which session.
3. Check if it was added to Administrators and if it has logged on.
4. Disable it, keep it as evidence, and look for the same name on other hosts.

## How an attacker avoids it

- Use a believable name without a dollar sign, such as helpdesk2.
- Take over an existing disabled account like Guest.

## The rule

```yaml
logsource:
  product: windows
detection:
  selection_registry:
    Channel: 'Microsoft-Windows-Sysmon/Operational'
    EventID: 13
    TargetObject|contains: '\SAM\Domains\Account\Users\Names\'
    TargetObject|endswith: '$\(Default)'
  # Event 4720 is for user accounts. Real machine accounts are logged as 4741.
  selection_security:
    Channel: 'Security'
    EventID: 4720
    TargetUserName|endswith: '$'
  condition: 1 of selection_*
```

[Open the full rule](../../rules/hidden-local-account.yml)

The first draft matched every new local account, including the ones Windows creates during setup. The final rule needs the dollar sign and adds the Security log as a second source.

I expected no false alerts at all. The unseen Windows 7 machine proved me wrong: Windows itself creates HomeGroupUser$ for the old HomeGroup feature. It is a good first entry for an allow-list.

<details>
<summary>The first draft</summary>

```yaml
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|contains: '\SAM\Domains\Account\Users\Names\'
  condition: selection
```

</details>

## Results

| Normal machine | Used for | Events checked | Alerts |
|---|---|---:|---:|
| Windows 10 | tuning | 216,139 | 0 |
| Server 2022, domain controller | tuning | 104,543 | 0 |
| Server 2022 | tuning | 66,628 | 0 |
| Windows 7 | the locked test | 10,931 | 1 |
| Windows 11 | the locked test | 473,884 | 0 |
| Windows 11, from 2023 | the locked test | 175,365 | 0 |
| Server 2022 on Azure | the locked test | 104,031 | 0 |

HomeGroupUser$, created by Windows 7 for the HomeGroup feature.

<details>
<summary>What caused the 1 alert</summary>

| Program or user | Alerts |
|---|---:|
| `WIN-DQ6SQUGKQRD$` | 1 |

</details>

**Found in the first lab**

- `DE_Fake_ComputerAccount_4720.evtx`, records 769629, 769634. A user account named like a computer.
- `persistence_hidden_local_account_sysmon.evtx`, record 596571

**Found in the second lab**

The unseen lab has no recording of this method.

**Not found, and why**

- `sysmon_local_account_creation_and_added_admingroup_12_13.evtx`: New accounts called support and sqlsvc. They are suspicious, but not hidden.

## In your SIEM

<details>
<summary>Elasticsearch, tested on 339,711 events</summary>

```lucene
(winlog.channel:Microsoft\-Windows\-Sysmon\/Operational AND event.code:13 AND registry.path:*\\SAM\\Domains\\Account\\Users\\Names\\* AND registry.path:*$\\\(Default\)) OR (winlog.channel:Security AND event.code:4720 AND winlog.event_data.TargetUserName:*$)
```

</details>

<details>
<summary>Splunk, converted but not run</summary>

```spl
(Channel="Microsoft-Windows-Sysmon/Operational" EventCode=13 TargetObject="*\\SAM\\Domains\\Account\\Users\\Names\\*" TargetObject="*$\\(Default)") OR (Channel="Security" EventCode=4720 TargetUserName="*$")
```

</details>

There is no Microsoft version. The converter produced a query with `endswith "\\SAM\\Domains\\Account\\Users\\Names*"`, which can never match, so it was rejected.

---

Previous: [WMI persistence](wmi-event-subscription.md). Next: [Impacket remote execution](impacket-remote-exec.md).
