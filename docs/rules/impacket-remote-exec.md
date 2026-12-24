<!-- Made by `ruleproof convert` from rules/, cases/, queries/ and results/. Do not edit by hand. -->
[RuleProof](../../README.md) / [All 16 rules](README.md)

# Impacket remote execution

Impacket is a popular toolkit for running commands on other Windows computers with a stolen password. To read the answer, it saves the output to a hidden share on the target and then downloads it. That leaves a very recognisable command line.

| ATT&CK | Severity | First lab | Second lab | Alerts on normal machines |
|---|---|---|---|---|
| [T1047](https://attack.mitre.org/techniques/T1047/) Windows Management Instrumentation<br>[T1021.002](https://attack.mitre.org/techniques/T1021/002/) SMB/Windows Admin Shares | Critical | 3 recordings | no attack to test | 0 on seven machines |

## The alert

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/rules/impacket-remote-exec-dark.png">
  <img width="600" src="../images/rules/impacket-remote-exec-light.png" alt="Windows event 1 from IEWIN7, with the parts that give the attack away marked in yellow. The same record is below as text.">
</picture>

Sysmon event 1. The pieces /Q /c, \\\\127.0.0.1\\ and 2\>&1 together mean: run quietly, and send all output to a share on this same machine.

The WMI service started a shell that runs whoami /all and writes the answer to ADMIN$. This is wmiexec.

<details>
<summary>The same record as text</summary>

```
Channel      Microsoft-Windows-Sysmon/Operational
EventID      1
Computer     IEWIN7
RecordID     9828
Time         2019-04-30T20:32:51.3248390Z
ParentImage  C:\Windows\System32\wbem\WmiPrvSE.exe
CommandLine  cmd.exe /Q /c whoami /all 1> \\127.0.0.1\ADMIN$\__1556656369.7 2>&1
User         IEWIN7\IEUser
```

From `LM_wmiexec_impacket_sysmon_whoami.evtx`.

</details>

## What to do first

1. Find the network logon just before it. Its source IP is where the attacker is.
2. List every command from the same parent. They are typed one at a time.
3. Assume the account is stolen. Disable it if your process allows.
4. Search other hosts for the same pattern and the same account.

## How an attacker avoids it

- Run Impacket with no output, so nothing is redirected.
- Edit the tool to use the computer name instead of 127.0.0.1.
- Use the PowerShell mode or another toolkit.

## The rule

```yaml
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|contains|all:
      - '/Q /c '
      - '\\\\127.0.0.1\\'
      - '2>&1'
  condition: selection
```

[Open the full rule](../../rules/impacket-remote-exec.yml)

The first draft looked for cmd.exe started by the WMI service. It missed dcomexec, which uses a different parent. It also flagged harmless WMI use that has nothing to do with Impacket. The final rule ignores the parent and matches the output trick.

Matching what the tool must do, rather than what started it, gave better coverage with fewer false alerts.

<details>
<summary>The first draft</summary>

```yaml
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    ParentImage|endswith: '\WmiPrvSE.exe'
    Image|endswith: '\cmd.exe'
  condition: selection
```

</details>

## Results

| Normal machine | Used for | Events checked | Alerts |
|---|---|---:|---:|
| Windows 10 | tuning | 2,215 | 0 |
| Server 2022, domain controller | tuning | 3,759 | 0 |
| Server 2022 | tuning | 1,274 | 0 |
| Windows 7 | the locked test | 659 | 0 |
| Windows 11 | the locked test | 2,246 | 0 |
| Windows 11, from 2023 | the locked test | 2,323 | 0 |
| Server 2022 on Azure | the locked test | 2,617 | 0 |

**Found in the first lab**

- `LM_impacket_docmexec_mmc_sysmon_01.evtx`, records 9833, 9838, 9839. dcomexec, missed by the first draft.
- `LM_wmiexec_impacket_sysmon_whoami.evtx`, records 9826, 9827, 9828
- `smbmap_upload_exec_sysmon.evtx`, records 421218, 421225, 421227. SMBMap, a different tool that uses the same trick.

**Found in the second lab**

The unseen lab used Empire and Covenant for remote execution, not Impacket.

**Not found, and why**

- `LM_wmi_PoisonHandler_Mr-Un1k0d3r_sysmon_1_13.evtx`: Remote execution through WMI without the output trick.

## In your SIEM

<details>
<summary>Elasticsearch, tested on 339,711 events</summary>

```lucene
winlog.channel:Microsoft\-Windows\-Sysmon\/Operational AND (event.code:1 AND (process.command_line:*\/Q\ \/c\ * AND process.command_line:*\\\\127.0.0.1\\* AND process.command_line:*2\>\&1*))
```

</details>

<details>
<summary>Splunk, converted but not run</summary>

```spl
source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 CommandLine="*/Q /c *" CommandLine="*\\\\127.0.0.1\\*" CommandLine="*2>&1*"
```

</details>

<details>
<summary>Microsoft Defender XDR, converted but not run</summary>

```kusto
DeviceProcessEvents
| where ProcessCommandLine contains "/Q /c " and ProcessCommandLine contains "\\\\127.0.0.1\\" and ProcessCommandLine contains "2>&1"
```

</details>

---

Previous: [Hidden local account](hidden-local-account.md). Next: [Web or SQL server starts a shell](server-process-spawns-shell.md).
