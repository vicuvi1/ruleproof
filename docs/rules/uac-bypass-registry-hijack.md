<!-- Made by `ruleproof convert` from rules/, cases/, queries/ and results/. Do not edit by hand. -->
[RuleProof](../../README.md) / [All 16 rules](README.md)

# UAC bypass via registry

UAC is the prompt that asks before a program gets administrator rights. A few Windows programs skip the prompt, and some of them look up a command in the user's own part of the registry. An attacker writes their program there, and Windows runs it as administrator.

| ATT&CK | Severity | First lab | Second lab | Alerts on normal machines |
|---|---|---|---|---|
| [T1548.002](https://attack.mitre.org/techniques/T1548/002/) Bypass User Account Control | High | 9 recordings | 1 of 1 | 0 on seven machines |

## The alert

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/rules/uac-bypass-registry-hijack-dark.png">
  <img width="600" src="../images/rules/uac-bypass-registry-hijack-light.png" alt="Windows event 13 from MSEDGEWIN10, with the parts that give the attack away marked in yellow. The same record is below as text.">
</picture>

Sysmon event 13 records registry changes. Writing to a handful of keys under HKU, the user's own hive, is the setup step. Examples are ms-settings and mscfile.

The command for the ms-settings link type now points to cmd.exe. Opening the Windows optional features tool will start it as administrator.

<details>
<summary>The same record as text</summary>

```
Channel       Microsoft-Windows-Sysmon/Operational
EventID       13
Computer      MSEDGEWIN10
RecordID      5273
Time          2019-08-03T10:14:02.9348265Z
Image         C:\Windows\explorer.exe
TargetObject  HKU\S-1-5-21-3461203602-4096304019-2269080069-1000_Classes\ms-settings\shell\open\command\(Default)
Details       C:\Windows\system32\cmd.exe
```

From `Sysmon_UACME_33.evtx`.

</details>

## What to do first

1. Read the Details field: which program was going to run as administrator?
2. Look for that program starting with High integrity in the next few seconds.
3. Find what wrote the key and how it reached the machine.
4. Remove the key, but save its value as evidence first.

## How an attacker avoids it

- Use a bypass that does not touch the registry, such as DLL hijacking.
- Use a new auto-elevating program whose key is not on the list.
- Rename the whole key instead of setting a value, which Sysmon logs as a different event.

## The rule

```yaml
logsource:
  product: windows
  category: registry_set
detection:
  # HKU is the user's own hive. Installers register file types in HKLM, which already needs admin.
  selection_user_hive:
    TargetObject|startswith: 'HKU\'
  selection_abused_key:
    TargetObject|contains:
      - '\ms-settings\shell\open\command\'
      - '\mscfile\shell\open\command\'
      - '\exefile\shell\open\command\'
      - '\exefile\shell\runas\command\'
      - '\Folder\shell\open\command\'
      - '\Launcher.SystemSettings\shell\open\command\'
      - '\AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2\shell\open\command\'
      - '\App Paths\control.exe\'
  condition: all of selection_*
```

[Open the full rule](../../rules/uac-bypass-registry-hijack.yml)

The first draft matched every 'shell\\open\\command' change, which is how normal software registers file types. It raised 1,618 false alerts on three machines. Limiting it to the user's hive and eight keys known to be abused brought that to zero.

The draft also missed two real bypasses, because one uses 'runas' and the other uses 'App Paths'. The final rule is both quieter and better.

<details>
<summary>The first draft</summary>

```yaml
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|contains: '\shell\open\command'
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

- `Sysmon_13_1_UACBypass_SDCLTBypass.evtx`, record 11122. Missed by the first draft.
- `Sysmon_13_1_UAC_Bypass_EventVwrBypass.evtx`, record 11112
- `Sysmon_UACME_33.evtx`, records 5272, 5273
- `Sysmon_UACME_45.evtx`, record 5664
- `Sysmon_UACME_53.evtx`, records 5696, 5698
- `Sysmon_UACME_56.evtx`, records 5944, 5946, 5953, 5955
- `UACME_61_Changepk.evtx`, record 112814
- `sysmon_13_1_compmgmtlauncherUACBypass.evtx`, record 15676
- `sysmon_1_13_UACBypass_AppPath_Control.evtx`, record 11264. Missed by the first draft.

**Found in the second lab**

- Invoke BypassUAC FodHelper

**Not found, and why**

- `LM_wmi_PoisonHandler_Mr-Un1k0d3r_sysmon_1_13.evtx`: A custom link type (ms-browser) pointed at cmd.exe. It is an attack, but not a UAC bypass.
- `sysmon_1_13_11_cmstp_ini_uacbypass.evtx`: A bypass that uses cmstp.exe and a settings file, not one of these keys.

## In your SIEM

<details>
<summary>Elasticsearch, tested on 339,711 events</summary>

```lucene
winlog.channel:Microsoft\-Windows\-Sysmon\/Operational AND (event.code:13 AND (registry.path:HKU\\* AND (registry.path:(*\\ms\-settings\\shell\\open\\command\\* OR *\\mscfile\\shell\\open\\command\\* OR *\\exefile\\shell\\open\\command\\* OR *\\exefile\\shell\\runas\\command\\* OR *\\Folder\\shell\\open\\command\\* OR *\\Launcher.SystemSettings\\shell\\open\\command\\* OR *\\AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2\\shell\\open\\command\\* OR *\\App\ Paths\\control.exe\\*))))
```

</details>

<details>
<summary>Splunk, converted but not run</summary>

```spl
source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=13 TargetObject="HKU\\*" (TargetObject IN ("*\\ms-settings\\shell\\open\\command\\*", "*\\mscfile\\shell\\open\\command\\*", "*\\exefile\\shell\\open\\command\\*", "*\\exefile\\shell\\runas\\command\\*", "*\\Folder\\shell\\open\\command\\*", "*\\Launcher.SystemSettings\\shell\\open\\command\\*", "*\\AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2\\shell\\open\\command\\*", "*\\App Paths\\control.exe\\*"))
```

</details>

<details>
<summary>Microsoft Sentinel, converted but not run</summary>

```kusto
Event
| where EventLog in ("Microsoft-Windows-Sysmon/Operational")
| extend TargetObject = extract(@'<Data Name="TargetObject">([^<]*)</Data>', 1, EventData)
| where EventLog =~ "Microsoft-Windows-Sysmon/Operational" and (EventID == 13 and (TargetObject startswith "HKU\\" and (TargetObject contains "\\ms-settings\\shell\\open\\command\\" or TargetObject contains "\\mscfile\\shell\\open\\command\\" or TargetObject contains "\\exefile\\shell\\open\\command\\" or TargetObject contains "\\exefile\\shell\\runas\\command\\" or TargetObject contains "\\Folder\\shell\\open\\command\\" or TargetObject contains "\\Launcher.SystemSettings\\shell\\open\\command\\" or TargetObject contains "\\AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2\\shell\\open\\command\\" or TargetObject contains "\\App Paths\\control.exe\\")))
```

</details>

---

Previous: [Trusted program runs a script](script-proxy-execution.md). Next: [windir override](user-environment-hijack.md).
