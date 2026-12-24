# attack

LSASS (`lsass.exe`) is the Windows process that checks passwords. To support single sign-on it keeps
password hashes and Kerberos tickets of logged-on users in its memory. An attacker who already has
administrator rights on one machine reads that memory, takes the hashes, and uses them to log on to
other machines. Mimikatz does this directly. ProcDump and Task Manager can write the memory to a file
that is read later on another computer.

All of these have to do one thing first: ask Windows for a handle to LSASS with permission to read its
memory. Sysmon event 10 records that request.

# logs

Three fields matter. `GrantedAccess` is a bit mask, and bit `0x10` is *read process memory*.
`SourceImage` is the program that asked. `CallTrace` lists the DLLs the request passed through, which
shows how the program asked.

# tuning

The first version fired on any process that opened LSASS with a mask that allows reading memory. On the
clean logs that is mostly noise: Process Explorer and an antivirus installer ask for full access
(`0x1fffff`) again and again.

I did not exclude those programs by name or folder, because an attacker can copy a file name. I looked
for something in the event that normal software does not do, and found four signs:

1. **A Mimikatz access mask.** `0x1010` never appears for LSASS in the clean logs.
2. **`UNKNOWN(` in the call trace.** The code that made the call belongs to no file on disk, which is
   what injected code and reflectively loaded PowerShell modules look like.
3. **`dbghelp.dll` or `dbgcore.dll` in the call trace.** These libraries write memory dumps.
4. **A call trace that does not start in `ntdll.dll`.** Normal software enters the kernel through
   `ntdll.dll`. Tools that make the system call themselves, to avoid security hooks, do not.

The remaining false positives are both from Process Explorer, on one host, with an `UNKNOWN(` frame. I
accept them: an analyst can close that alert in a minute, and an exclusion would be a hiding place.

# evasion

The rule needs one of the four signs, so an attacker avoids it by having none of them:

- Ask for `0x1410` from an ordinary program and read the memory without a minidump library. MalSeclogon
  does this in the recordings, and the rule misses it.
- Clone LSASS first and dump the clone, as ProcDump does with `-r`. The rule misses that too.
- Read memory from the kernel with a vulnerable driver, so that no suspicious handle appears.
- Rename nothing: the rule does not look at names, so renaming the tool does not help the attacker.

Good partners for this rule are LSA protection (RunAsPPL) and Credential Guard, which prevent the read,
and a rule on `.dmp` files written by unusual programs.

# triage

1. Look at `SourceImage`. Is it a known admin or security tool, and does it run from its normal folder?
2. Check which user ran it (`SourceUser` on newer Sysmon versions, otherwise the process creation event with the same
   `SourceProcessGUID`). Was an administrator working on this machine at that time?
3. Open the parent process and command line in Sysmon event 1. Word, a browser or `wmiprvse.exe` as an
   ancestor makes this urgent.
4. Search for files created by the same process in the next minutes, especially large files or `.dmp` files.
5. If it is not explained, treat every account that was logged on to the machine as exposed. Escalate to
   Tier 2, ask for the host to be isolated, and list those accounts for a password reset.
