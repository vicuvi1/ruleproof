# attack

User Account Control (UAC) asks for permission before a program gets administrator rights. Some Windows programs are
trusted and get these rights without a question. A few of them first look in the registry to find out what to start next, and
they look in the user's own part, which needs no special rights to change. The attacker writes a command there, starts
the trusted program, and the command runs with high rights.

# logs

Sysmon event 13 shows the registry value. The path tells which trusted program is the target: `mscfile` is read by Event
Viewer, `ms-settings` by `fodhelper.exe`, `Environment\windir` by a cleanup task.

# tuning

The first version fired on every `shell\open\command` that was written for a user. That is how normal software registers
a link or file type, for example Zoom, VS Code and OneDrive.

The names of those programs were not the answer. I asked a different question: **which of these keys does a trusted Windows
program read?** This gives a short list, and nothing in the clean logs writes to it. Reading the other UAC recordings also
showed attacks that my first version could not see, because they change an environment variable or an *App Paths* entry. I added
those, so the final rule catches more attacks and has less noise.

# evasion

- Use a key that is not on the list. New ones are found regularly. The UACME project documents many methods.
- Use a method without the registry, such as planting a DLL. Several recordings in the dataset do that, and this rule is
  not made for them.
- Write the command under another name and link to it with a `CurVer` value.
- Rename a registry key into place. Sysmon reports that as event 14, which this rule does not read.

# triage

1. Read `Details`. A path to `cmd.exe`, PowerShell or a file in a user folder means that this is an attack or a test.
2. Look at `Image`, the program that wrote the value, and at its parent process.
3. Find what happened next: in the following minute, look for `fodhelper.exe`, `eventvwr.exe`, `sdclt.exe` or
   `wsreset.exe`, and what they started with `IntegrityLevel: High`.
4. This is usually the second step. Find out how the attacker got onto the machine.
5. If a process was started with high rights, escalate to Tier 2 and ask for isolation.
