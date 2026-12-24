<!-- Made by `ruleproof convert` from rules/, cases/, queries/ and results/. Do not edit by hand. -->
[RuleProof](../../README.md) / [All 16 rules](README.md)

# LSASS memory access, version 2

The first version of this rule raised 6,250 alerts on seven normal machines. This one asks a better question. Many programs open LSASS, so it also looks at how the program asked.

| ATT&CK | Severity | First lab | Second lab | Alerts on normal machines |
|---|---|---|---|---|
| [T1003.001](https://attack.mitre.org/techniques/T1003/001/) LSASS Memory | High | 9 recordings | 6 of 6 | 2 on seven machines |

> [!NOTE]
> Written in round two, after the locked test. All seven normal machines were used to tune it, so its alert count is not a test on new machines.

## The alert

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/rules/lsass-memory-access-v2-dark.png">
  <img width="600" src="../images/rules/lsass-memory-access-v2-light.png" alt="Windows event 10 from alice.insecurebank.local, with the parts that give the attack away marked in yellow. The same record is below as text.">
</picture>

Sysmon event 10 has a CallTrace field. It lists the Windows files the request passed through. Normal software goes in through ntdll.dll. Password dumpers often come from injected code, from a memory dump library, or skip ntdll.dll to avoid security tools.

Dumpert talks to Windows directly. The call trace starts inside the tool itself instead of ntdll.dll, and normal software does not do that.

<details>
<summary>The same record as text</summary>

```
Channel        Microsoft-Windows-Sysmon/Operational
EventID        10
Computer       alice.insecurebank.local
RecordID       238374
Time           2019-06-21T07:35:37.3291855Z
SourceImage    C:\Users\administrator\Desktop\x64\Outflank-Dumpert.exe
TargetImage    C:\Windows\system32\lsass.exe
GrantedAccess  0x1fffff
CallTrace      C:\Users\administrator\Desktop\x64\Outflank-Dumpert.exe+134da|C:\Users\administrator\Desktop\x64\Outflank-Dumpert.exe+12e6d|C:\Users\administrator\Desktop\x64\Outflank-Dumpert.exe+13f09|C:\Users\administrator\Desktop\x64\Outflank-Dumpert.exe+13dae|C:\Users\administrator\Desktop\x64\Outflank-Dumpert.exe+13c6e|C:\Users\administrator\Desktop\x64\Outflank-Dumpert.exe+13f99|C:\Windows\system32\KERNEL32.DLL+13d2|C:\Windows\SYSTEM32\ntdll.dll+154f4
```

From `sysmon_10_11_outlfank_dumpert_and_andrewspecial_memdump.evtx`.

</details>

## What to do first

1. Look at the source program: is it a known tool, in its normal folder?
2. Find out which user ran it, and whether an administrator was working there at that time.
3. Open the parent process. Word, a browser or wmiprvse.exe above it makes this urgent.
4. Look for a large new file or a .dmp file from the same process in the next minutes.
5. If nothing explains it, isolate the host and treat every account logged in there as exposed.

## How an attacker avoids it

- Ask for 0x1410 from an ordinary program and avoid the memory dump library. MalSeclogon does this and gets past.
- Copy LSASS first and read the copy, as ProcDump can.
- Read the memory from a vulnerable driver, so that no suspicious request appears.

## The rule

```yaml
logsource:
    product: windows
    category: process_access
detection:
    lsass:
        TargetImage|endswith: '\lsass.exe'
    mask_mimikatz:
        GrantedAccess:
            - '0x1010'
            - '0x1038'
            - '0x1438'
            - '0x143a'
    mask_can_read_memory:
        GrantedAccess:
            - '0x1410'
            - '0x1418'
            - '0x101ffb'
            - '0x1f1fff'
            - '0x1f3fff'
            - '0x1fffff'
    call_from_unbacked_memory:
        CallTrace|contains: 'UNKNOWN('
    call_through_minidump_library:
        CallTrace|contains:
            - '\dbghelp.dll+'
            - '\dbgcore.dll+'
    call_trace_present:
        CallTrace|contains: '+'
    call_starts_in_ntdll:
        CallTrace|startswith: 'C:\Windows\SYSTEM32\ntdll.dll+'
    condition: >-
        lsass and (mask_mimikatz or (mask_can_read_memory and
        (call_from_unbacked_memory or call_through_minidump_library or
        (call_trace_present and not call_starts_in_ntdll))))
```

[Open the full rule](../../rules/next/lsass-memory-access-v2.yml)

Version 1 excluded trusted folders and still failed. Version 2 excludes nobody by name or folder, because an attacker can copy a name. It asks for one of four signs: an access value Mimikatz uses, a call from memory that belongs to no file, a memory dump library, or a call that skips ntdll.dll.

This is the better rule, but it is not free. It misses four recordings in the first lab that version 1 caught, because those tools look like normal software in the call trace. A quieter rule that people read is worth more than one nobody can keep switched on.

<details>
<summary>Version 1, for comparison</summary>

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

</details>

## Results

| Normal machine | Used for | Events checked | Alerts |
|---|---|---:|---:|
| Windows 10 | tuning | 34,266 | 0 |
| Server 2022, domain controller | tuning | 27,183 | 0 |
| Server 2022 | tuning | 6,127 | 0 |
| Windows 7 | tuning | 6,211 | 0 |
| Windows 11 | tuning | 60,746 | 0 |
| Windows 11, from 2023 | tuning | 593,139 | 0 |
| Server 2022 on Azure | tuning | 891,691 | 2 |

Both alerts are Process Explorer on one machine. The second lab shows a bigger weakness, with 16 more alerts in six other recordings. Nine are PowerShell remoting, six are a log collector from Azure and one is PowerShell in a password theft recording. PowerShell and .NET compile code in memory, which looks like injected code to this rule. A network that uses PowerShell remoting should expect false alerts.

<details>
<summary>What caused the 2 alerts</summary>

| Program or user | Alerts |
|---|---:|
| `procexp64.exe` | 2 |

</details>

**Found in the first lab**

- `PanacheSysmon_vs_AtomicRedTeam01.evtx`, record 4112
- `CA_sysmon_hashdump_cmd_meterpreter.evtx`, record 9065
- `babyshark_mimikatz_powershell.evtx`, records 22, 30
- `ppl_bypass_ppldump_knowdll_hijack_sysmon_security.evtx`, record 564598
- `sysmon_10_11_lsass_memdump.evtx`, records 4434, 4442
- `sysmon_10_11_outlfank_dumpert_and_andrewspecial_memdump.evtx`, records 238374, 238376, 238379, 238381, 238382, 238384, 238388
- `sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx`, record 4807
- `sysmon_3_10_Invoke-Mimikatz_hosted_Github.evtx`, record 10273
- `discovery_meterpreter_ps_cmd_process_listing_sysmon_10.evtx`, record 8341

**Found in the second lab**

- Lsass Memory Dump via Syscalls
- Lsass Memory Dump via Comsvcs.dll
- RDP TaskManager LSASS Dump
- Empire Mimikatz LogonPasswords
- Empire Mimikatz Lsadump LSA Patch
- Empire Over-Pass-The-Hash

**Not found, and why**

- `sysmon_10_11_outlfank_dumpert_and_andrewspecial_memdump.evtx`: Record 238386: AndrewSpecial's first handle: a WOW64 process, so the call starts in ntdll.dll like normal software. Its second handle (238388) is caught.
- `sysmon_2x10_lsass_with_different_pid_RtlCreateProcessReflection.evtx`: Record 2125126: ProcDump opens LSASS with full access, but no minidump library is in the call trace.
- `sysmon_2x10_lsass_with_different_pid_RtlCreateProcessReflection.evtx`: Record 2125128: ProcDump64 opens LSASS with full access, but no minidump library is in the call trace.
- `sysmon_2x10_lsass_with_different_pid_RtlCreateProcessReflection.evtx`: Record 2125129: ProcDump64 clones LSASS (RtlCreateProcessReflection) and dumps the clone.
- `tutto_malseclogon.evtx`: Record 619520: MalSeclogon asks for 0x1410 from an ordinary executable, the same pattern as many installers.
- `DE_BYOV_Zam64_CA_Memdump_sysmon_7_10.evtx`: Record 20013: The tool uses a vulnerable driver; the visible call looks like a normal OpenProcess.
- `sysmon_20_21_1_CommandLineEventConsumer.evtx`: Record 16118: python.exe asks for 0x1410 through ctypes; nothing in the call trace separates it from normal software.
- `sysmon_privesc_from_admin_to_system_handle_inheritance.evtx`: Record 16149: python.exe opens LSASS to inherit its SYSTEM token, not to read its memory.

## In your SIEM

<details>
<summary>Elasticsearch, tested on 339,711 events</summary>

```lucene
winlog.channel:Microsoft\-Windows\-Sysmon\/Operational AND (event.code:10 AND (winlog.event_data.TargetImage:*\\lsass.exe AND ((winlog.event_data.GrantedAccess:(0x1010 OR 0x1038 OR 0x1438 OR 0x143a)) OR ((winlog.event_data.GrantedAccess:(0x1410 OR 0x1418 OR 0x101ffb OR 0x1f1fff OR 0x1f3fff OR 0x1fffff)) AND (winlog.event_data.CallTrace:*UNKNOWN\(* OR (winlog.event_data.CallTrace:(*\\dbghelp.dll\+* OR *\\dbgcore.dll\+*)) OR (winlog.event_data.CallTrace:*\+* AND (NOT winlog.event_data.CallTrace:C\:\\Windows\\SYSTEM32\\ntdll.dll\+*)))))))
```

</details>

<details>
<summary>Splunk, converted but not run</summary>

```spl
source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=10 TargetImage="*\\lsass.exe" (GrantedAccess IN ("0x1010", "0x1038", "0x1438", "0x143a") OR ((GrantedAccess IN ("0x1410", "0x1418", "0x101ffb", "0x1f1fff", "0x1f3fff", "0x1fffff")) (CallTrace="*UNKNOWN(*" OR CallTrace IN ("*\\dbghelp.dll+*", "*\\dbgcore.dll+*") OR (CallTrace="*+*" NOT CallTrace="C:\\Windows\\SYSTEM32\\ntdll.dll+*"))))
```

</details>

<details>
<summary>Microsoft Sentinel, converted but not run</summary>

```kusto
Event
| where EventLog in ("Microsoft-Windows-Sysmon/Operational")
| extend TargetImage = extract(@'<Data Name="TargetImage">([^<]*)</Data>', 1, EventData)
| extend GrantedAccess = extract(@'<Data Name="GrantedAccess">([^<]*)</Data>', 1, EventData)
| extend CallTrace = extract(@'<Data Name="CallTrace">([^<]*)</Data>', 1, EventData)
| where EventLog =~ "Microsoft-Windows-Sysmon/Operational" and (EventID == 10 and (TargetImage endswith "\\lsass.exe" and ((GrantedAccess in~ ("0x1010", "0x1038", "0x1438", "0x143a")) or ((GrantedAccess in~ ("0x1410", "0x1418", "0x101ffb", "0x1f1fff", "0x1f3fff", "0x1fffff")) and (CallTrace contains "UNKNOWN(" or (CallTrace contains "\\dbghelp.dll+" or CallTrace contains "\\dbgcore.dll+") or (CallTrace contains "+" and (not(CallTrace startswith "C:\\Windows\\SYSTEM32\\ntdll.dll+"))))))))
```

</details>

---

Previous: [Web or SQL server starts a shell](server-process-spawns-shell.md). Next: [Suspicious scheduled task](scheduled-task-creation.md).
