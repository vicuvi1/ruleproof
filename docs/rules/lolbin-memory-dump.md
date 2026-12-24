<!-- Made by `ruleproof convert` from rules/, cases/, queries/ and results/. Do not edit by hand. -->
[RuleProof](../../README.md) / [All 16 rules](README.md)

# Memory dump with trusted tools

Attackers often avoid bringing their own password dumper. Windows and Sysinternals already include tools that can save a process's memory to a file, and those tools are trusted.

| ATT&CK | Severity | First lab | Second lab | Alerts on normal machines |
|---|---|---|---|---|
| [T1003.001](https://attack.mitre.org/techniques/T1003/001/) LSASS Memory | High | 3 recordings | 1 of 1 | 0 on seven machines |

## The alert

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/rules/lolbin-memory-dump-dark.png">
  <img width="600" src="../images/rules/lolbin-memory-dump-light.png" alt="Windows event 1 from DESKTOP-PIU87N6, with the parts that give the attack away marked in yellow. The same record is below as text.">
</picture>

Sysmon event 1 records the command line. Each tool needs a telltale argument to do this: MiniDump for comsvcs.dll, /fullmemdmp for rdrleakdiag, and lsass as the target for ProcDump.

rdrleakdiag.exe is a Microsoft memory leak tool. Here it is told to write the full memory of process 668, which is LSASS, to the desktop.

<details>
<summary>The same record as text</summary>

```
Channel      Microsoft-Windows-Sysmon/Operational
EventID      1
Computer     DESKTOP-PIU87N6
RecordID     5226
Time         2020-09-28T12:47:36.1979437Z
Image        C:\Windows\System32\rdrleakdiag.exe
CommandLine  rdrleakdiag.exe  /p 668 /o C:\Users\wanwan\Desktop /fullmemdmp /snap
ParentImage  C:\Windows\System32\cmd.exe
User         DESKTOP-PIU87N6\wanwan
```

From `sysmon_rdrleakdiag_lsass_dump.evtx`.

</details>

## What to do first

1. Find out which process was dumped. Match the process ID in the command to a process on that host.
2. Find the output file, and check whether it was copied or uploaded.
3. Ask the user or support team if they were collecting a crash dump.
4. If the target was LSASS, treat it as credential theft and escalate.

## How an attacker avoids it

- Call the comsvcs.dll function by number (#24) instead of by name.
- Rename ProcDump and target LSASS by process ID, so neither word appears.
- Use a tool that is not on this list.

## The rule

```yaml
logsource:
  product: windows
  category: process_creation
detection:
  selection_comsvcs:
    CommandLine|contains|all:
      - 'comsvcs'
      - 'MiniDump'
  selection_rdrleakdiag:
    CommandLine|contains|all:
      - 'rdrleakdiag'
      - 'fullmemdmp'
  selection_procdump:
    CommandLine|contains|all:
      - 'procdump'
      - 'lsass'
  condition: 1 of selection_*
```

[Open the full rule](../../rules/lolbin-memory-dump.yml)

The first draft matched the tool names alone. It was quiet on the clean logs, but any harmless use of ProcDump would have raised an alert. The final rule also needs the argument that makes the use dangerous.

In the comsvcs recording the dumped process is actually Notepad, not LSASS. The author was showing the method safely. The file name alone would have led me to claim an LSASS dump that never happened.

<details>
<summary>The first draft</summary>

```yaml
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|contains:
      - 'comsvcs'
      - 'rdrleakdiag'
      - 'procdump'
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

- `PanacheSysmon_vs_AtomicRedTeam01.evtx`, record 4124. ProcDump aimed at LSASS by Atomic Red Team.
- `sysmon_10_1_memdump_comsvcs_minidump.evtx`, record 32154. The method is real, but the target is Notepad.
- `sysmon_rdrleakdiag_lsass_dump.evtx`, record 5226

**Found in the second lab**

- Lsass Memory Dump via Comsvcs.dll

**Not found, and why**

- `sysmon_10_11_outlfank_dumpert_and_andrewspecial_memdump.evtx`: Custom dumping tools, not trusted ones. The LSASS access rule catches these.

## In your SIEM

<details>
<summary>Elasticsearch, tested on 339,711 events</summary>

```lucene
winlog.channel:Microsoft\-Windows\-Sysmon\/Operational AND (event.code:1 AND ((process.command_line:*comsvcs* AND process.command_line:*MiniDump*) OR (process.command_line:*rdrleakdiag* AND process.command_line:*fullmemdmp*) OR (process.command_line:*procdump* AND process.command_line:*lsass*)))
```

</details>

<details>
<summary>Splunk, converted but not run</summary>

```spl
source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 ((CommandLine="*comsvcs*" CommandLine="*MiniDump*") OR (CommandLine="*rdrleakdiag*" CommandLine="*fullmemdmp*") OR (CommandLine="*procdump*" CommandLine="*lsass*"))
```

</details>

<details>
<summary>Microsoft Defender XDR, converted but not run</summary>

```kusto
DeviceProcessEvents
| where (ProcessCommandLine contains "comsvcs" and ProcessCommandLine contains "MiniDump") or (ProcessCommandLine contains "rdrleakdiag" and ProcessCommandLine contains "fullmemdmp") or (ProcessCommandLine contains "procdump" and ProcessCommandLine contains "lsass")
```

</details>

---

Previous: [LSASS memory access](lsass-memory-access.md). Next: [DCSync](dcsync.md).
