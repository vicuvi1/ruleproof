# attack

A Windows service starts automatically and usually runs as SYSTEM, the most powerful local account. Attackers create services
to stay on a machine, to run a command on a remote machine, or to go from administrator to SYSTEM.

# logs

When a service is created, `services.exe` writes its program path to the registry value `ImagePath`. Sysmon event 13 records that. The
name of a service can be anything. The path cannot lie so easily.

# tuning

The first version fired on every new or changed service, which means on every installer and driver. The final rule only looks
at paths that make little sense for a service: a command interpreter, PsExec, or a file in a folder where normal users can write.

My first attempt searched for `\Users\` anywhere in the value and hit the Zoom service, which has a user folder as an *argument*. Now the path
has to **start** there. That removed the noise without an exclusion for Zoom.

One false positive remains: the Malwarebytes installer runs a service from the user's `Temp` folder for a short time. Malware does exactly the same, so I
keep the alert.

# evasion

- Put the program in `C:\Windows` or `C:\Program Files`. An administrator can do that, and the rule stays silent.
- Use any other unusual folder. The service from Atomic Red Team lies in `C:\AtomicRedTeam`, and the rule misses it. I did not add
  that folder, because no real attacker uses it. It would only improve my own numbers.
- Load a vulnerable driver. The recorded one was in the normal driver folder. A list of known bad driver hashes is the better tool for this.
- Change an existing service, for example its `ServiceDll`, instead of `ImagePath`.

# triage

1. Read the full path in `Details`. A command with `echo … > \\.\pipe\` is Meterpreter's `getsystem`. A long encoded PowerShell command
   means remote execution.
2. Is the file still there? Check its signature and its hash.
3. Find the logon at the same time (event 4624, type 3). A network logon means that the service was created from another machine.
4. Was new software installed at this moment? Look for `msiexec.exe` or a setup program.
5. Without an installer or a known administrator, escalate to Tier 2 and ask for isolation.
