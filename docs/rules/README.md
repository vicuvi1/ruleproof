<!-- Made by `ruleproof convert`. Do not edit by hand. -->
[RuleProof](../../README.md)

# All 16 rules

Each page shows a real log record, what to do first, how an attacker could avoid the rule, and every recording it was tested on. They are grouped by what the attacker wants.

- **Second lab** counts the attacks each rule was made to find, in recordings that were not used to write it.
- **Alerts** is the total on seven normal machines, where nothing bad happened. "No logs" means they never recorded the events the rule reads, so it is untested, not perfect.

## Steal passwords

| Rule | What happens | Second lab | Alerts |
|---|---|---:|---:|
| [LSASS memory access](lsass-memory-access.md) | Windows keeps the passwords and tickets of logged-in users inside a process called LSASS. To steal them, a tool first has to open that process with permission to read its memory. This rule watches for that moment. | 6 of 6 | 6,250 |
| [LSASS memory access, version 2](lsass-memory-access-v2.md) | The first version of this rule raised 6,250 alerts on seven normal machines. This one asks a better question. Many programs open LSASS, so it also looks at how the program asked. | 6 of 6 | 2 |
| [Memory dump with trusted tools](lolbin-memory-dump.md) | Attackers often avoid bringing their own password dumper. Windows and Sysinternals already include tools that can save a process's memory to a file, and those tools are trusted. | 1 of 1 | 0 |
| [DCSync](dcsync.md) | Domain controllers copy password data to each other all day. DCSync is when an attacker with the right permissions pretends to be a domain controller and asks for that copy. | 2 of 2 | no logs |

## Hide

| Rule | What happens | Second lab | Alerts |
|---|---|---:|---:|
| [Event log cleared](event-log-cleared.md) | Clearing the event log is like wiping security camera footage. Windows writes one last event to say it happened, and that event survives. | no attack to test | 8 |
| [Trusted program runs a script](script-proxy-execution.md) | Some companies only allow programs signed by Microsoft. Attackers get around that by asking a signed program, such as regsvr32 or mshta, to download and run their script. | 4 of 6 | 0 |

## Become administrator

| Rule | What happens | Second lab | Alerts |
|---|---|---:|---:|
| [UAC bypass via registry](uac-bypass-registry-hijack.md) | UAC is the prompt that asks before a program gets administrator rights. A few Windows programs skip the prompt, and some of them look up a command in the user's own part of the registry. An attacker writes their program there, and Windows runs it as administrator. | 1 of 1 | 0 |
| [windir override](user-environment-hijack.md) | Some scheduled tasks that run as administrator find their program through the variable %windir%. If a user sets their own windir, the task looks where the attacker wants. | no attack to test | 0 |

## Stay on the computer

| Rule | What happens | Second lab | Alerts |
|---|---|---:|---:|
| [WMI persistence](wmi-event-subscription.md) | WMI can run a command whenever something happens, such as five minutes after startup. Attackers use it to come back after a reboot, because it does not show up in the usual startup lists. | 2 of 2 | no logs |
| [Suspicious scheduled task](scheduled-task-creation.md) | A scheduled task starts a program at a set time or when someone logs in. Attackers use one to come back after a restart, or to download their code again every hour. | 3 of 4 | 6 |
| [BITS job starts a program](bits-job-persistence.md) | BITS is the Windows service that downloads updates in the background. A download job can start a program when it ends. Attackers make a job that never ends properly, so Windows keeps starting their program again, even after a restart. | no attack to test | 0 |
| [Hidden local account](hidden-local-account.md) | Computer accounts in Windows end with a dollar sign, and the 'net user' command leaves them out. An attacker can give a normal user account the same ending so it is easy to overlook. | no attack to test | 1 |

## Move to other computers

| Rule | What happens | Second lab | Alerts |
|---|---|---:|---:|
| [Impacket remote execution](impacket-remote-exec.md) | Impacket is a popular toolkit for running commands on other Windows computers with a stolen password. To read the answer, it saves the output to a hidden share on the target and then downloads it. That leaves a very recognisable command line. | no attack to test | 0 |
| [Service runs a shell](service-runs-shell.md) | A Windows service is a background program that runs with the highest rights. Real services point to a program file. When a service points to a command prompt instead, somebody is using it to run commands. | 4 of 6 | 0 |
| [PsExec, even when renamed](psexec-named-pipe.md) | PsExec is a Microsoft tool that runs commands on another computer. Attackers like it because it is signed and often allowed, and they rename it so that a search for its name finds nothing. | 1 of 1 | 0 |

## Get in through a server

| Rule | What happens | Second lab | Alerts |
|---|---|---:|---:|
| [Web or SQL server starts a shell](server-process-spawns-shell.md) | A web server should serve pages. If it starts a command prompt, somebody is probably sending it commands through a planted page called a web shell. The same goes for a database server. | 1 of 1 | 0 |
