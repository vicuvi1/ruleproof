<!-- Made by `ruleproof convert` from rules/, cases/, queries/ and results/. Do not edit by hand. -->
[RuleProof](../../README.md) / [All 16 rules](README.md)

# LSASS memory access

Windows keeps the passwords and tickets of logged-in users inside a process called LSASS. To steal them, a tool first has to open that process with permission to read its memory. This rule watches for that moment.

| ATT&CK | Severity | First lab | Second lab | Alerts on normal machines |
|---|---|---|---|---|
| [T1003.001](https://attack.mitre.org/techniques/T1003/001/) LSASS Memory | High | 13 recordings | 6 of 6 | 4 on tuned machines, 6,246 on new ones |

> [!WARNING]
> This is the locked version that failed. [Version 2](lsass-memory-access-v2.md) fixes most of it.

## The alert

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/rules/lsass-memory-access-dark.png">
  <img width="600" src="../images/rules/lsass-memory-access-light.png" alt="Windows event 10 from PC04.example.corp, with the parts that give the attack away marked in yellow. The same record is below as text.">
</picture>

Sysmon event 10 records one process opening another. The important field is GrantedAccess. The value 0x1010 is the exact pair of rights Mimikatz asks for: read memory (0x10) and query basic information (0x1000).

mimikatz.exe, running from a user desktop, opened lsass.exe with 0x1010. There is no normal reason for this.

<details>
<summary>The same record as text</summary>

```
Channel        Microsoft-Windows-Sysmon/Operational
EventID        10
Computer       PC04.example.corp
RecordID       4807
Time           2019-03-17T19:37:11.6619304Z
SourceImage    C:\Users\IEUser\Desktop\mimikatz_trunk\Win32\mimikatz.exe
TargetImage    C:\Windows\system32\lsass.exe
GrantedAccess  0x1010
CallTrace      C:\Windows\SYSTEM32\ntdll.dll+4595c|C:\Windows\system32\KERNELBASE.dll+8185|C:\Users\IEUser\Desktop\mimikatz_trunk\Win32\mimikatz.exe+5c5a9|C:\Users\IEUser\Desktop\mimikatz_trunk\Win32\mimikatz.exe+5c86c|C:\Users\IEUser\Desktop\mimikatz_trunk\Win32\mimikatz.exe+5cbd2|C:\Users\IEUser\Desktop\mimikatz_trunk\Win32\mimikatz.exe+5c4ff|C:\Users\IEUser\Desktop\mimikatz_trunk\Win32\mimikatz.exe+3b3d3
```

From `sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx`.

</details>

## What to do first

1. Check the source program: its path, signer and hash. A user folder or temp folder is a bad sign.
2. Look for a new .dmp file or an outbound connection from the same process in the next few minutes.
3. If it is not a known security tool, isolate the host and treat every account logged in there as exposed.
4. Escalate with the source path, access mask, host, user and time.

## How an attacker avoids it

- Ask for fewer rights. PPLdump first opened LSASS with 0x1000, which this rule ignores.
- Copy LSASS from a snapshot or a cloned process, so the original is never opened with these rights.
- Run from inside a program that is excluded, such as csrss.exe.

## The rule

```yaml
logsource:
  product: windows
  category: process_access
detection:
  selection:
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess:
      - '0x1010'
      - '0x1410'
      - '0x1438'
      - '0x143a'
      - '0x1f1fff'
      - '0x1fffff'
  # Exact paths, not file names: msiexec.exe in a user's Downloads folder still alerts.
  filter_windows:
    SourceImage:
      - 'C:\Windows\Sysmon.exe'
      - 'C:\Windows\Sysmon64.exe'
      - 'C:\Windows\System32\csrss.exe'
      - 'C:\Windows\System32\MRT.exe'
      - 'C:\Windows\System32\msiexec.exe'
      - 'C:\Windows\SysWOW64\msiexec.exe'
      - 'C:\Windows\System32\wininit.exe'
  # Installed software may query LSASS, but does not need full control of it.
  filter_installed_software:
    SourceImage|startswith:
      - 'C:\Program Files\'
      - 'C:\Program Files (x86)\'
    GrantedAccess: '0x1410'
  condition: selection and not 1 of filter_*
```

[Open the full rule](../../rules/lsass-memory-access.yml)

The first draft had no exceptions and raised 69 false alerts on three machines, mostly from the Malicious Software Removal Tool, Windows Installer and Sysmon itself. I excluded those by full path, so a copy with the same name in another folder still alerts. Programs in Program Files are excluded only for 0x1410, not for full control.

This is the rule that failed the unseen test. On my tuning machines, no antivirus installer and no Process Explorer had raised an alert. The unseen ones had both, and the rule matched 6,246 times. Counted by program it is 22 things to review, but a SOC could not run it as it is. The rule stays frozen here so the result stays honest. The next version should group alerts by source program and lower the severity of signed security tools.

<details>
<summary>The first draft</summary>

```yaml
logsource:
  product: windows
  category: process_access
detection:
  selection:
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess:
      - '0x1010'
      - '0x1410'
      - '0x1438'
      - '0x143a'
      - '0x1f1fff'
      - '0x1fffff'
  condition: selection
```

</details>

## Results

| Normal machine | Used for | Events checked | Alerts |
|---|---|---:|---:|
| Windows 10 | tuning | 34,266 | 3 |
| Server 2022, domain controller | tuning | 27,183 | 0 |
| Server 2022 | tuning | 6,127 | 1 |
| Windows 7 | the locked test | 6,211 | 0 |
| Windows 11 | the locked test | 60,746 | 3 |
| Windows 11, from 2023 | the locked test | 593,139 | 2,483 |
| Server 2022 on Azure | the locked test | 891,691 | 3,760 |

Unseen machines: Process Explorer (3,750 matches) and an Avast installer (2,379) cause 98% of them. Neither is malicious.

<details>
<summary>What caused the 6,250 alerts</summary>

| Program or user | Alerts |
|---|---:|
| `procexp64.exe` | 3,750 |
| `avastinst4.exe` | 2,379 |
| `AviraSecurityCenterAgent.exe` | 41 |
| `wmiprvse.exe` | 18 |
| `setup.exe` | 16 |
| `update.exe` | 8 |
| `avguard.exe` | 6 |
| `sched.exe` | 5 |
| `MBAMInstallerService.exe` | 5 |
| `DropboxUpdate.exe` | 4 |
| `avcenter.exe` | 4 |
| `avira_system_speedup.tmp` | 4 |
| `snmp.exe` | 2 |
| `avmailc7.exe` | 2 |
| `instup.exe` | 2 |
| `netstat.exe` | 2 |
| `target.exe` | 1 |
| `taskmgr.exe` | 1 |

</details>

**Found in the first lab**

- `PanacheSysmon_vs_AtomicRedTeam01.evtx`, record 4112
- `CA_sysmon_hashdump_cmd_meterpreter.evtx`, record 9065
- `babyshark_mimikatz_powershell.evtx`, records 22, 30
- `ppl_bypass_ppldump_knowdll_hijack_sysmon_security.evtx`, records 564597, 564598. The dump runs inside services.exe, a real Windows program.
- `sysmon_10_11_lsass_memdump.evtx`, records 4434, 4442. ProcDump, then Task Manager.
- `sysmon_10_11_outlfank_dumpert_and_andrewspecial_memdump.evtx`, records 238374, 238376, 238379, 238381, 238382, 238384, 238386, 238388
- `sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx`, record 4807
- `sysmon_2x10_lsass_with_different_pid_RtlCreateProcessReflection.evtx`, records 2125126, 2125128, 2125129
- `sysmon_3_10_Invoke-Mimikatz_hosted_Github.evtx`, record 10273
- `tutto_malseclogon.evtx`, record 619520
- `DE_BYOV_Zam64_CA_Memdump_sysmon_7_10.evtx`, record 20013
- `discovery_meterpreter_ps_cmd_process_listing_sysmon_10.evtx`, record 8341. A Meterpreter process listing that also opened LSASS.
- `sysmon_20_21_1_CommandLineEventConsumer.evtx`, record 16118. The WinPwnage tool opened LSASS while testing something else.

**Found in the second lab**

- Lsass Memory Dump via Syscalls
- Lsass Memory Dump via Comsvcs.dll
- RDP TaskManager LSASS Dump
- Empire Mimikatz LogonPasswords
- Empire Mimikatz Lsadump LSA Patch
- Empire Over-Pass-The-Hash

**Not found, and why**

- `CA_hashdump_4663_4656_lsass_access.evtx`: The same behaviour logged by Windows itself (events 4656 and 4663). This rule only reads Sysmon.
- `sysmon_rdrleakdiag_lsass_dump.evtx`: rdrleakdiag made LSASS copy itself, so event 10 never appeared. The memory dump rule catches it instead.

## In your SIEM

<details>
<summary>Elasticsearch, tested on 339,711 events</summary>

```lucene
winlog.channel:Microsoft\-Windows\-Sysmon\/Operational AND (event.code:10 AND ((winlog.event_data.TargetImage:*\\lsass.exe AND (winlog.event_data.GrantedAccess:(0x1010 OR 0x1410 OR 0x1438 OR 0x143a OR 0x1f1fff OR 0x1fffff))) AND (NOT ((process.executable:(C\:\\Windows\\Sysmon.exe OR C\:\\Windows\\Sysmon64.exe OR C\:\\Windows\\System32\\csrss.exe OR C\:\\Windows\\System32\\MRT.exe OR C\:\\Windows\\System32\\msiexec.exe OR C\:\\Windows\\SysWOW64\\msiexec.exe OR C\:\\Windows\\System32\\wininit.exe)) OR ((process.executable:(C\:\\Program\ Files\\* OR C\:\\Program\ Files\ \(x86\)\\*)) AND winlog.event_data.GrantedAccess:0x1410)))))
```

</details>

<details>
<summary>Splunk, converted but not run</summary>

```spl
source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=10 TargetImage="*\\lsass.exe" (GrantedAccess IN ("0x1010", "0x1410", "0x1438", "0x143a", "0x1f1fff", "0x1fffff")) NOT (SourceImage IN ("C:\\Windows\\Sysmon.exe", "C:\\Windows\\Sysmon64.exe", "C:\\Windows\\System32\\csrss.exe", "C:\\Windows\\System32\\MRT.exe", "C:\\Windows\\System32\\msiexec.exe", "C:\\Windows\\SysWOW64\\msiexec.exe", "C:\\Windows\\System32\\wininit.exe") OR ((SourceImage IN ("C:\\Program Files\\*", "C:\\Program Files (x86)\\*")) GrantedAccess="0x1410"))
```

</details>

<details>
<summary>Microsoft Sentinel, converted but not run</summary>

```kusto
Event
| where EventLog in ("Microsoft-Windows-Sysmon/Operational")
| extend TargetImage = extract(@'<Data Name="TargetImage">([^<]*)</Data>', 1, EventData)
| extend GrantedAccess = extract(@'<Data Name="GrantedAccess">([^<]*)</Data>', 1, EventData)
| extend SourceImage = extract(@'<Data Name="SourceImage">([^<]*)</Data>', 1, EventData)
| where EventLog =~ "Microsoft-Windows-Sysmon/Operational" and (EventID == 10 and ((TargetImage endswith "\\lsass.exe" and (GrantedAccess in~ ("0x1010", "0x1410", "0x1438", "0x143a", "0x1f1fff", "0x1fffff"))) and (not(((SourceImage in~ ("C:\\Windows\\Sysmon.exe", "C:\\Windows\\Sysmon64.exe", "C:\\Windows\\System32\\csrss.exe", "C:\\Windows\\System32\\MRT.exe", "C:\\Windows\\System32\\msiexec.exe", "C:\\Windows\\SysWOW64\\msiexec.exe", "C:\\Windows\\System32\\wininit.exe")) or ((SourceImage startswith "C:\\Program Files\\" or SourceImage startswith "C:\\Program Files (x86)\\") and GrantedAccess =~ "0x1410"))))))
```

</details>

---

Previous: [BITS job starts a program](bits-job-persistence.md). Next: [Memory dump with trusted tools](lolbin-memory-dump.md).
