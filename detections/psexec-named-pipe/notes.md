# attack

PsExec is an administration tool from Microsoft that runs commands on another machine. It copies a small service to the target,
starts it, and sends input and output through named pipes. Attackers like it because it is signed and often allowed. They
also rename the service, so that a search for `PSEXESVC` finds nothing.

# logs

Sysmon event 17 is a new pipe and event 18 is a connection to a pipe. For every session PsExec creates three pipes, and their names end in
`-stdin`, `-stdout` and `-stderr`. Renaming the service changes the start of the name, but not the end.

# tuning

The first version only looked for the default name. It produced no noise, but it missed the renamed service completely. So here tuning
did not mean less noise, it meant **one more attack**. The endings of the three pipes never appear in the clean logs.

Zero false positives needs a warning. Nobody used PsExec on those machines. In a company whose administrators use it every
day, this rule will fire every day.

# evasion

- Use a different tool. Impacket, for example, has its own pipe names. Its `psexec.py` uses `RemCom_` names, and `wmiexec.py`
  needs no service.
- Change the pipe names in an open source copy of the tool.
- Use WinRM, scheduled tasks or remote desktop, which are different techniques.

# triage

1. Which program created the pipe? `C:\Windows\PSEXESVC.exe` is the default. A name like `svchost.exe` directly in `C:\Windows` is a lie,
   because the real one is in `System32`.
2. Find where the session came from: a network logon (event 4624, type 3) at the same second gives account and source address.
3. Ask whether that administrator worked on this host. If the service was renamed, assume it is an attack.
4. Look at the child processes of the service. They are the commands that were run.
5. Check whether the same source reached other machines, and escalate if it did.
