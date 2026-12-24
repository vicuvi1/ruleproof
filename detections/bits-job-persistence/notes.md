# attack

BITS is the Windows service that downloads updates in the background. A download job can have a *notify command*, a program that starts when the job is
finished or fails. Attackers create a job that never finishes properly. The service then starts their program again and again, also after a
restart. The program's parent is a Windows service, not the attacker's shell.

# logs

There are two moments to see. First, `bitsadmin /setnotifycmdline` attaches the program. Later, the service host `svchost.exe -k netsvcs`
starts it. The second is stronger, because it also appears when the job was created without `bitsadmin`.

# tuning

The first version fired on every child of this service host. Many Windows services share it: Windows Update, scheduled tasks, the UAC window. So almost everything
it found was normal.

Newer Windows versions write the name of the service on the command line (`-s Schedule`, `-s BITS`). With another name, it cannot be
BITS. Without a name, I accept only shells and script hosts. That removed all false positives and kept every attack event.

# evasion

- Use a program that is not on the list, on an old system where the service name is missing.
- Windows computers with little memory still share one service host and add `-p` to the command line. The rule does not cover that. I tested it, it caught no
  additional attack and brought three false positives from normal scheduled tasks.
- Create the job with PowerShell and use only the download, not the notify command.

# triage

1. Which program was started, and does its command line contain a web address?
2. List the jobs on the host: `bitsadmin /list /allusers /verbose`. The notify command and the download address are in the output.
3. Read the log *Microsoft-Windows-Bits-Client/Operational* to find when the job was created and by whom.
4. On older systems, check first whether a scheduled task explains the process. It has the same parent.
5. If the notify command is not from known software, escalate. Save the job list before the job is cancelled.
