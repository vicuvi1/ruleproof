# Record your own attacks

The results in this project use public recordings. This guide is for making your own, so you can try the rules on an attack you ran yourself.

> [!WARNING]
> I have not tested these steps on a real machine yet. Use a virtual machine you can throw away, never a computer you or anyone else uses. These tests change system settings and set off antivirus.

## 1. Prepare a safe machine

1. Install a Windows 10 or 11 evaluation copy in VirtualBox or Hyper-V.
2. Download [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) and [Atomic Red Team](https://github.com/redcanaryco/invoke-atomicredteam/wiki/Installing-Invoke-AtomicRedTeam) in the machine.
3. Copy [`sysmon.xml`](sysmon.xml) into it.
4. Disconnect its network. Set the adapter to "Not attached".
5. Take a snapshot. You will go back to it after every test.

## 2. Turn on the logs

In PowerShell as administrator:

```powershell
.\Sysmon64.exe -accepteula -i sysmon.xml
auditpol /set /subcategory:"User Account Management" /success:enable
```

## 3. Run one test

Always read what a test does before you run it:

```powershell
Invoke-AtomicTest T1546.003 -ShowDetailsBrief
Invoke-AtomicTest T1546.003 -TestNumbers 1
```

| Technique | Rule that should alert |
|---|---|
| T1546.003 | WMI persistence |
| T1548.002 | UAC bypass via registry, or windir override |
| T1218.005, T1218.010 | Trusted program runs a script |
| T1003.001 | LSASS memory access, or memory dump with trusted tools |
| T1685.005 | Event log cleared. Older Atomic Red Team versions list it as T1070.001 |

Some tests download files and will fail without a network. That is fine, because the command is still logged.

## 4. Save the logs and scan them

```powershell
wevtutil epl Microsoft-Windows-Sysmon/Operational C:\sysmon.evtx
wevtutil epl Security C:\security.evtx
wevtutil epl System C:\system.evtx
```

Copy the three files into `lab/captures/` (Git ignores them), go back to the snapshot, and run:

```bash
ruleproof scan lab/captures
```

If a rule stays silent, check that the event was recorded before you blame the rule.
