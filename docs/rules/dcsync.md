<!-- Made by `ruleproof convert` from rules/, cases/, queries/ and results/. Do not edit by hand. -->
[RuleProof](../../README.md) / [All 16 rules](README.md)

# DCSync

Domain controllers copy password data to each other all day. DCSync is when an attacker with the right permissions pretends to be a domain controller and asks for that copy.

| ATT&CK | Severity | First lab | Second lab | Alerts on normal machines |
|---|---|---|---|---|
| [T1003.006](https://attack.mitre.org/techniques/T1003/006/) DCSync | Critical | 1 recording | 2 of 2 | no logs |

## The alert

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/rules/dcsync-dark.png">
  <img width="600" src="../images/rules/dcsync-light.png" alt="Windows event 4662 from DC1.insecurebank.local, with the parts that give the attack away marked in yellow. The same record is below as text.">
</picture>

Security event 4662 on the domain controller. The Properties field holds two IDs that mean 'replicate directory changes'. What matters is who asked: a real domain controller uses a machine account, whose name ends in a dollar sign.

The Administrator user, not a domain controller, used the "Get Changes All" right (1131f6ad). That right includes password hashes.

<details>
<summary>The same record as text</summary>

```
Channel          Security
EventID          4662
Computer         DC1.insecurebank.local
RecordID         202793
Time             2019-05-08T02:10:43.4872170Z
SubjectUserName  Administrator
ObjectName       %{c6faf700-bfe4-452a-a766-424f84c29583}
AccessMask       0x100
Properties       %%7688  {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}  {19195a5b-6da0-11d0-afd3-00c04fd930c9}
```

From `CA_DCSync_4662.evtx`.

</details>

## What to do first

1. Confirm the account is not a directory sync service, such as Microsoft Entra Connect.
2. Find the logon session (SubjectLogonId) and the computer it came from.
3. Treat every password hash in the domain as stolen until shown otherwise. Escalate immediately.
4. Do not reset the krbtgt account alone. The incident lead has to plan that.

## How an attacker avoids it

- Use the machine account of a real or fake domain controller, because names ending in $ are excluded.
- Steal the database file itself (NTDS.dit) instead of asking for replication.
- Turn off directory service auditing, which this rule depends on.

## The rule

```yaml
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4662
    AccessMask: '0x100'
    Properties|contains:
      - '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'  # DS-Replication-Get-Changes
      - '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'  # DS-Replication-Get-Changes-All
  # Domain controllers replicate all day, using their own machine accounts.
  filter_machine_account:
    SubjectUserName|endswith: '$'
  condition: selection and not filter_machine_account
```

[Open the full rule](../../rules/dcsync.yml)

The first draft had no exception for domain controllers. In another attack recording it flagged DC1$ three times, exactly one hour apart. That was normal replication. Excluding names that end in a dollar sign removed them and kept all three real events.

A recording of an attack also contains normal activity. If I had counted every match in an attack file as a success, the draft would have looked better than the final rule.

<details>
<summary>The first draft</summary>

```yaml
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4662
    Properties|contains:
      - '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
      - '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
  condition: selection
```

</details>

## Results

| Normal machine | Used for | Events checked | Alerts |
|---|---|---:|---:|
| Windows 10 | tuning | 0 | no logs |
| Server 2022, domain controller | tuning | 0 | no logs |
| Server 2022 | tuning | 0 | no logs |
| Windows 7 | the locked test | 0 | no logs |
| Windows 11 | the locked test | 0 | no logs |
| Windows 11, from 2023 | the locked test | 0 | no logs |
| Server 2022 on Azure | the locked test | 0 | no logs |

Untested, not perfect. None of the seven machines recorded the events this rule reads, so zero alerts here proves nothing.

**Found in the first lab**

- `CA_DCSync_4662.evtx`, records 202791, 202792, 202793

**Found in the second lab**

- Covenant DCSync
- Empire DCSync

**Not found, and why**

- `ACL_ForcePwd_SPNAdd_User_Computer_Accounts.evtx`: Correctly ignored: DC1$ is a domain controller doing its normal replication.

## In your SIEM

<details>
<summary>Elasticsearch, tested on 339,711 events</summary>

```lucene
winlog.channel:Security AND ((event.code:4662 AND winlog.event_data.AccessMask:0x100 AND (winlog.event_data.Properties:(*1131f6aa\-9c07\-11d1\-f79f\-00c04fc2dcd2* OR *1131f6ad\-9c07\-11d1\-f79f\-00c04fc2dcd2*))) AND (NOT user.name:*$))
```

</details>

<details>
<summary>Splunk, converted but not run</summary>

```spl
source="WinEventLog:Security" EventCode=4662 AccessMask="0x100" (Properties IN ("*1131f6aa-9c07-11d1-f79f-00c04fc2dcd2*", "*1131f6ad-9c07-11d1-f79f-00c04fc2dcd2*")) NOT SubjectUserName="*$"
```

</details>

<details>
<summary>Microsoft Sentinel, converted but not run</summary>

```kusto
SecurityEvent
| where (EventID == 4662 and AccessMask =~ "0x100" and (Properties contains "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2" or Properties contains "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2")) and (not(SubjectUserName endswith "$"))
```

</details>

---

Previous: [Memory dump with trusted tools](lolbin-memory-dump.md). Next: [Event log cleared](event-log-cleared.md).
