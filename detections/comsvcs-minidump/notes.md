# attack

`comsvcs.dll` is a normal Windows library with a function called `MiniDump`. It writes the memory of any
process to a file. An attacker with administrator rights calls it through `rundll32` and gives the process ID
of LSASS. The result is a file with password hashes, made without bringing any tool to the machine.

# logs

Everything is in the command line of one process creation event. It also shows a limit of this rule: the
target is only a number.

# tuning

There was nothing to tune. The first version matched the word `comsvcs` in any command line, and even that never
appeared in the clean logs. I still made the rule narrower, because it should say what it means:
the library **and** the dump function, by name or by its number 24.

The recording also taught me something. Its name says *memdump*, but process 4868 was Notepad. The technique
is real, the target is harmless. I kept the recording and I say so, because the rule cannot see the difference either.

# evasion

- Copy `comsvcs.dll` under another name and call the function by number. The word `comsvcs` disappears.
- Write the number in another form. `rundll32` accepts large or negative numbers that wrap around to 24.
- Call `MiniDump` from a program or a PowerShell script instead of `rundll32`.

The rule on [LSASS memory access](../lsass-memory-access/) is the safety net. It looks at the memory access,
which all these variants still need.

# triage

1. Take the process ID from the command line and find which process it was. If it was `lsass.exe`, treat this
   as credential theft.
2. Look at the parent process. `wmiprvse.exe` or `services.exe` means that the command probably came from another
   machine.
3. Find the dump file. Its path is in the command line. Check if it still exists and if it was copied.
4. Ask the owner of the account whether they made a crash dump. Few people do it this way.
5. If LSASS was the target, escalate to Tier 2 and ask for isolation and password resets for all accounts that were
   logged on.
