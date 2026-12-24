<!-- Made by `ruleproof convert` from rules/, cases/, queries/ and results/. Do not edit by hand. -->
[RuleProof](../../README.md) / [All 16 rules](README.md)

# Web or SQL server starts a shell

A web server should serve pages. If it starts a command prompt, somebody is probably sending it commands through a planted page called a web shell. The same goes for a database server.

| ATT&CK | Severity | First lab | Second lab | Alerts on normal machines |
|---|---|---|---|---|
| [T1505.003](https://attack.mitre.org/techniques/T1505/003/) Web Shell<br>[T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application | High | 3 recordings | 1 of 1 | 0 on seven machines |

## The alert

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/rules/server-process-spawns-shell-dark.png">
  <img width="600" src="../images/rules/server-process-spawns-shell-light.png" alt="Windows event 1 from IEWIN7, with the parts that give the attack away marked in yellow. The same record is below as text.">
</picture>

Sysmon event 1, where the parent is w3wp.exe (the IIS web server) or sqlservr.exe and the child is a shell.

The web server account ran "net user" to list the accounts. That is often the first thing someone types into a new web shell.

<details>
<summary>The same record as text</summary>

```
Channel      Microsoft-Windows-Sysmon/Operational
EventID      1
Computer     IEWIN7
RecordID     1044
Time         2019-05-24T01:33:53.1124866Z
ParentImage  C:\Windows\System32\inetsrv\w3wp.exe
Image        C:\Windows\System32\cmd.exe
CommandLine  "c:\windows\system32\cmd.exe" /c net user
User         IIS APPPOOL\DefaultAppPool
```

From `LM_typical_IIS_webshell_sysmon_1_10_traces.evtx`.

</details>

## What to do first

1. Read the command and check whether the application is known to run it.
2. Look in the web logs for a POST request at the same second. The page it used is the web shell.
3. List new or changed files in the web folders.
4. Keep the server logs and escalate. The server is reachable from outside.

## How an attacker avoids it

- Run commands inside the web server process, without starting anything.
- Start a program that is not in the shell list, such as notepad.exe or a renamed copy.
- Attack a different server, such as Tomcat, which is not listed.

## The rule

```yaml
logsource:
  product: windows
  category: process_creation
detection:
  selection_server:
    ParentImage|endswith:
      - '\w3wp.exe'
      - '\sqlservr.exe'
  selection_shell:
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
      - '\pwsh.exe'
      - '\cscript.exe'
      - '\wscript.exe'
  condition: all of selection_*
```

[Open the full rule](../../rules/server-process-spawns-shell.yml)

The first draft alerted on any child process. The clean machines were quiet, but real IIS servers start compilers and error reporters all day, so I limited it to shells and script engines.

That choice has a cost, and I kept it visible. In one recording the web server started notepad.exe to hide malicious code in it. The draft caught it and the final rule does not.

<details>
<summary>The first draft</summary>

```yaml
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    ParentImage|endswith:
      - '\w3wp.exe'
      - '\sqlservr.exe'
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

- `discovery_sysmon_1_iis_pwd_and_config_discovery_appcmd.evtx`, record 5875. IIS starting encoded PowerShell.
- `LM_typical_IIS_webshell_sysmon_1_10_traces.evtx`, record 1044
- `sysmon_1_exec_via_sql_xpcmdshell.evtx`, record 56509. SQL Server using xp\_cmdshell.

**Found in the second lab**

- Exchange ProxyLogon SSRF RCE Vuln POC

**Not found, and why**

- `privesc_rotten_potato_from_webshell_metasploit_sysmon_1_8_3.evtx`: IIS started notepad.exe. The first draft caught it, the final rule does not.

## In your SIEM

<details>
<summary>Elasticsearch, tested on 339,711 events</summary>

```lucene
winlog.channel:Microsoft\-Windows\-Sysmon\/Operational AND (event.code:1 AND ((process.parent.executable:(*\\w3wp.exe OR *\\sqlservr.exe)) AND (process.executable:(*\\cmd.exe OR *\\powershell.exe OR *\\pwsh.exe OR *\\cscript.exe OR *\\wscript.exe))))
```

</details>

<details>
<summary>Splunk, converted but not run</summary>

```spl
source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 (ParentImage IN ("*\\w3wp.exe", "*\\sqlservr.exe")) (Image IN ("*\\cmd.exe", "*\\powershell.exe", "*\\pwsh.exe", "*\\cscript.exe", "*\\wscript.exe"))
```

</details>

<details>
<summary>Microsoft Defender XDR, converted but not run</summary>

```kusto
DeviceProcessEvents
| where (InitiatingProcessFolderPath endswith "\\w3wp.exe" or InitiatingProcessFolderPath endswith "\\sqlservr.exe") and (FolderPath endswith "\\cmd.exe" or FolderPath endswith "\\powershell.exe" or FolderPath endswith "\\pwsh.exe" or FolderPath endswith "\\cscript.exe" or FolderPath endswith "\\wscript.exe")
```

</details>

---

Previous: [Impacket remote execution](impacket-remote-exec.md). Next: [LSASS memory access, version 2](lsass-memory-access-v2.md).
