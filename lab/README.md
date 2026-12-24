# Record your own attacks

The results in this project come from other people's recordings. This guide is for making your own: run ten small attacks in a virtual machine you can throw away, export the logs, and check that the same rules catch them.

> [!WARNING]
> **Not tested yet.** These scripts were written without a Windows machine and have never run on one. Automated tests only check that each rule matches a hand-written example of the event the attack should leave behind.

## Stay safe

- Use a virtual machine with nothing you care about in it. Never your own computer, and never a school or work network.
- Take a snapshot before you start, and go back to it when you finish. The scripts clean up, but only the snapshot guarantees a clean machine.
- No shared folders, no shared clipboard, no real passwords.
- One test writes the machine's passwords to a file. The cleanup deletes it.
- Microsoft Defender will block some of these tests. That is a result worth writing down. To record the events anyway, turn off real-time protection by hand, in this machine only.

## Steps

1. Install a Windows 10 or 11 evaluation copy in VirtualBox, VMware or Hyper-V. Take a snapshot.
2. Copy this folder into the machine. Download [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) and put `Sysmon64.exe` in the same folder. Read its licence before you accept it.
3. Install [Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam/wiki/Installing-Invoke-AtomicRedTeam). Unpack the test definitions to `C:\AtomicRedTeam`, at the version this list was written for: [`a0e3f9bc69fe`](https://github.com/redcanaryco/atomic-red-team/tree/a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6).
4. Switch the network adapter to "Host-only". Some tests try to download a harmless file. That will fail, but the command is still logged.
5. Open PowerShell as administrator in this folder:

   ```powershell
   .\setup.ps1 -ThisIsADisposableVM
   .\run-tests.ps1 -ThisIsADisposableVM
   ```

6. Copy the new folder inside `exports` into `lab/captures/` on your own computer. Git ignores it, because the logs contain machine and account names.
7. Check the result:

   ```bash
   ruleproof lab
   ```

It prints the matching record numbers for each attack and fails if a rule stayed silent. If the logs contain no events of the type a rule reads, it says "not tested" instead of "no alert".

## The ten checks

| Rule | Atomic Red Team test | Cleanup |
|---|---|---|
| `lolbin-memory-dump` and `lsass-memory-access-v2` | T1003.001, dump LSASS with comsvcs.dll | Deletes the dump file |
| `uac-bypass-registry-hijack` | T1548.002, bypass UAC with Fodhelper | Deletes the `ms-settings` key |
| `scheduled-task-creation` | T1053.005, scheduled task startup script | Deletes both tasks |
| `script-proxy-execution` | T1218.010, regsvr32 with a remote script | Nothing to clean. Close the calculator if it opened |
| `bits-job-persistence` | T1197, persist, download and execute | Deletes the file. Check `bitsadmin /list /allusers` and cancel a job named AtomicBITS |
| `wmi-event-subscription` | T1546.003, CommandLineEventConsumer | Deletes the subscription |
| `service-runs-shell` | T1569.002, execute a command as a service | Deletes the service and its marker file |
| `hidden-local-account` | T1564.002, create a hidden user | The test's own cleanup leaves the account behind because of a typo, so `run-tests.ps1` deletes it |
| `event-log-cleared` | T1685.005, clear logs, set to the Security log | Nothing. The old log is gone |

These rules have no test here:

- `dcsync` needs a domain controller, so a second machine.
- `psexec-named-pipe` needs PsExec, which has its own licence.
- `impacket-remote-exec` needs a second machine to attack from.
- `server-process-spawns-shell` needs a web or SQL server.
- `user-environment-hijack` has no test in this list yet.
- `lsass-memory-access` is the locked first version. Version 2 replaces it.
