<!-- Made by `ruleproof convert` from rules/, cases/, queries/ and results/. Do not edit by hand. -->
[RuleProof](../../README.md) / [All 16 rules](README.md)

# Event log cleared

Clearing the event log is like wiping security camera footage. Windows writes one last event to say it happened, and that event survives.

| ATT&CK | Severity | First lab | Second lab | Alerts on normal machines |
|---|---|---|---|---|
| [T1685.005](https://attack.mitre.org/techniques/T1685/005/) Clear Windows Event Logs | High | 26 recordings | no attack to test | 1 on tuned machines, 7 on new ones |

## The alert

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/rules/event-log-cleared-dark.png">
  <img width="600" src="../images/rules/event-log-cleared-light.png" alt="Windows event 104 from PC01.example.corp, with the parts that give the attack away marked in yellow. The same record is below as text.">
</picture>

Security event 1102 for the Security log, and System event 104 for the other logs. Both name the user who did it.

user01 cleared the System log. The first draft only looked for event 1102 and would have missed this.

<details>
<summary>The same record as text</summary>

```
Channel           System
EventID           104
Computer          PC01.example.corp
RecordID          27736
Time              2019-03-19T23:34:25.8943413Z
SubjectUserName   user01
UserData_Channel  System
```

From `DE_104_system_log_cleared.evtx`.

</details>

## What to do first

1. Identify the user, and check for a change ticket or a machine being rebuilt.
2. Use logs already forwarded to the SIEM to see what happened in the hour before.
3. Look for other signs on that host: new services, new accounts, remote logons.
4. If nobody can explain it, escalate. What was removed matters more than the clearing itself.

## How an attacker avoids it

- Stop the event log service or suspend its threads, so nothing is written and nothing needs clearing.
- Delete single records with a custom tool.
- Turn off auditing before acting.

## The rule

```yaml
logsource:
  product: windows
detection:
  selection_security_log:
    Channel: 'Security'
    EventID: 1102
  selection_other_log:
    Channel: 'System'
    EventID: 104
  condition: 1 of selection_*
```

[Open the full rule](../../rules/event-log-cleared.yml)

The first draft watched the Security log only. Adding event 104 covers the other logs, and costs a few more alerts when administrators clear logs on purpose.

Every match on the clean machines is real: whoever built the machine cleared its logs. The rule is correct and the activity is harmless, so the analyst needs context, not a stricter rule.

<details>
<summary>The first draft</summary>

```yaml
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 1102
  condition: selection
```

</details>

## Results

| Normal machine | Used for | Events checked | Alerts |
|---|---|---:|---:|
| Windows 10 | tuning | 1 | 1 |
| Server 2022, domain controller | tuning | 0 | 0 |
| Server 2022 | tuning | 0 | 0 |
| Windows 7 | the locked test | 0 | 0 |
| Windows 11 | the locked test | 0 | 0 |
| Windows 11, from 2023 | the locked test | 4 | 4 |
| Server 2022 on Azure | the locked test | 3 | 3 |

Every one is an Administrator clearing logs while the test machine was being prepared.

<details>
<summary>What caused the 8 alerts</summary>

| Program or user | Alerts |
|---|---:|
| `Administrator` | 7 |
| `user` | 1 |

</details>

**Found in the first lab**

- `DE_RDP_Tunnel_5156.evtx`, record 227693. The author cleared the log just before recording.
- `ACL_ForcePwd_SPNAdd_User_Computer_Accounts.evtx`, record 198238040. The author cleared the log just before recording.
- `CA_chrome_firefox_opera_4663.evtx`, record 4987. The author cleared the log just before recording.
- `Zerologon_CVE-2020-1472_DFIR_System_NetLogon_Error_EventID_5805.evtx`, record 63220. The author cleared the log just before recording.
- `Zerologon_VoidSec_CVE-2020-1472_4626_LT3_Anonym_follwedby_4742_DC_Anony_DC.evtx`, record 768617. The author cleared the log just before recording.
- `kerberos_pwd_spray_4771.evtx`, record 887106. The author cleared the log just before recording.
- `remote_pwd_reset_rpc_mimikatz_postzerologon_target_DC.evtx`, record 769792. The author cleared the log just before recording.
- `remote_sam_registry_access_via_backup_operator_priv.evtx`, record 2988521. The author cleared the log just before recording.
- `DE_104_system_log_cleared.evtx`, record 27736. System log cleared.
- `DE_1102_security_log_cleared.evtx`, record 452811. Security log cleared.
- `DE_suspicious_remote_eventlog_svc_access_5145.evtx`, record 772605. The author cleared the log just before recording.
- `dicovery_4661_net_group_domain_admins_target.evtx`, record 565591. The author cleared the log just before recording.
- `discovery_bloodhound.evtx`, record 32853. The author cleared the log just before recording.
- `discovery_psloggedon.evtx`, record 32950. The author cleared the log just before recording.
- `LM_4624_mimikatz_sekurlsa_pth_source_machine.evtx`, record 432901. The author cleared the log just before recording.
- `LM_ScheduledTask_ATSVC_target_host.evtx`, record 566821. The author cleared the log just before recording.
- `LM_WMIC_4648_rpcss.evtx`, record 433307. The author cleared the log just before recording.
- `net_share_drive_5142.evtx`, record 6272. The author cleared the log just before recording.
- `remote task update 4624 4702 same logonid.evtx`, record 2171289. The author cleared the log just before recording.
- `DACL_DCSync_Right_Powerview_ Add-DomainObjectAcl.evtx`, record 198242566. The author cleared the log just before recording.
- `persistence_security_dcshadow_4742.evtx`, record 203050. The author cleared the log just before recording.
- `4624 LT3 AnonymousLogon Localhost - JuicyPotato.evtx`, record 25048. The author cleared the log just before recording.
- `NTLM2SelfRelay-med0x2e-security_4624_4688.evtx`, record 21365. The author cleared the log just before recording.
- `Runas_4624_4648_Webshell_CreateProcessAsUserA.evtx`, record 161471. The author cleared the log just before recording.
- `samaccount_spoofing_CVE-2021-42287_CVE-2021-42278_DC_securitylogs.evtx`, record 2982081. The author cleared the log just before recording.
- `security_4624_4673_token_manip.evtx`, record 18195. The author cleared the log just before recording.

**Found in the second lab**

The unseen lab has no recording about log clearing. The rule did fire in 47 of its recordings, because their author also cleared logs before starting.

**Not found, and why**

- `DE_EventLog_Service_Crashed.evtx`: The logging service was crashed instead of cleared, so there is no 1102 or 104.

## In your SIEM

<details>
<summary>Elasticsearch, tested on 339,711 events</summary>

```lucene
(winlog.channel:Security AND event.code:1102) OR (winlog.channel:System AND event.code:104)
```

</details>

<details>
<summary>Splunk, converted but not run</summary>

```spl
(Channel="Security" EventCode=1102) OR (Channel="System" EventCode=104)
```

</details>

There is no Microsoft version. The converter does not support this rule's event type.

---

Previous: [DCSync](dcsync.md). Next: [Trusted program runs a script](script-proxy-execution.md).
