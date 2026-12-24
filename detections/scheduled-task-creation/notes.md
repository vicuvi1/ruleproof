# attack

A scheduled task starts a program at a certain time or at logon. Attackers use it to come back after a restart, to run as SYSTEM, or to
download their code again every hour. The program `schtasks.exe` is part of Windows.

# logs

The command line of `schtasks /create` has everything: `/tr` is the program, `/sc` the schedule and `/ru` the account. With `/xml`, these details
are in a file and only the file path is visible.

# tuning

The first version fired on every new task, and most installers create one. The final rule wants a suspicious action: a script host or shell, a
web address, a shadow copy, or a definition file in a temporary folder.

{{ d.clean.after }} false positives remain. They are all installers that unpack an XML file to a temporary folder: Avira and a codec
pack. I first excluded installers by the name of their temporary folder (`is-….tmp`), which brought the number down to one. Then I removed that
exclusion again. Any attacker can name a folder like that, and a few alerts on installation days are the lower price.

# evasion

- Create the task without `schtasks.exe`: with PowerShell, through the COM interface or directly in the registry. Then this rule sees
  nothing. Security event 4698 covers these cases, but the clean logs contain none, so I could not test a rule for it.
- Start an ordinary looking program from a normal folder. The recording that starts `calc.exe` shows this gap.
- Put the XML file in a folder that is not temporary.

# triage

1. Read the action after `/tr`. For `/xml`, get the file or export the task with `schtasks /query /tn NAME /xml`.
2. Look at the parent process. An installer from a known vendor is probably harmless. `mshta.exe`, Word or a script host is not.
3. Which account runs the task? `/ru System` from a normal user's session is a warning sign.
4. Has the task already run? Look for child processes of the Schedule service (`svchost.exe -k netsvcs -p -s Schedule`).
5. If the action downloads or decodes something, escalate and block the address.
