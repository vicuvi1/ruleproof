# attack

`regsvr32`, `mshta` and `rundll32` are signed by Microsoft and exist on every Windows machine. All three can run a script, even one from
the internet. The attacker's code then runs inside a trusted program, which gets around simple application
control and draws less attention.

# logs

The command line is the evidence. `regsvr32` normally gets a local file, so a web address with `scrobj.dll` is not normal. `rundll32` normally gets a DLL and a
function name, so `javascript:` is not normal.

# tuning

The first version fired whenever one of the three programs started. Windows itself and every installer do that. The final rule fires only when a
script, a web address or a known launcher function is on the command line.

A bug on the way: I wrote `/i:\\` to find network paths. In Sigma, two backslashes mean **one**, so the rule matched normal Dropbox
installations with `/i:\"hklm_reg\"`. The clean logs showed it at once. Without them I would have shipped it.

# evasion

- Start a malicious DLL from disk with `rundll32`. That is the largest group of misses. The command line looks like normal use, so
  a rule for it needs the file's location, its signature or the parent process.
- Start `mshta` through DCOM. The address of the script then never appears on the command line.
- Break up the words. `rundll32` accepts commas, spaces and quotes in many places.
- Rename a copy of the program. Adding a check on `OriginalFileName` would help, but older Sysmon versions, and most of these
  recordings, do not have that field.

# triage

1. Read the command line. Is there a web address? Search for it in the proxy logs and in a reputation service. Do not open it.
2. Look at the parent. Word, Outlook or a browser means that a user probably opened something.
3. Look at the children of the process, and at network connections (Sysmon event 3) with the same `ProcessGuid`.
4. Has another machine contacted the same address?
5. If the script was downloaded, escalate to Tier 2, isolate the host and block the address.
