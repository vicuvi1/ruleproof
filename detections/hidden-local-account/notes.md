# attack

If the name of a local account ends with `$`, the command `net user` does not show it, because Windows treats such names like computer
accounts. An attacker creates one, adds it to the administrators and has a way back that a quick check will not find.

# logs

`lsass.exe` writes every new local account to the registry under `SAM\Domains\Account\Users\Names`. Sysmon event 13 shows the name. This works
even if auditing of account management is off, and even if the attacker edits the registry instead of using `net user`.

# tuning

The first version fired for every account name that was written. In the clean logs these are the built-in accounts such as
`Administrator` and `Guest`, written when Windows is set up. The final rule wants a name that ends with `$`.

One known exception is not in the numbers. Windows 7 creates an account called `HomeGroupUser$` for its home network feature. It appears in the Security log of
the Windows 7 machine, but not in its Sysmon log, so the rule did not fire on it here. On old clients it could.

# evasion

- Use a normal name such as `support` or `sqlsvc`. Another recording does this, and it needs a rule for *all* new local accounts.
- Activate the existing `Guest` account, or take over its identity (RID hijacking).
- Create the account in the domain, where it is not in this registry key.

# triage

1. Which account is it, and is the machine a client, a server or a domain controller?
2. Find event 4720 with the same name in the Security log. It shows who created the account.
3. Was it added to a group? Look for event 4732, especially for *Administrators*.
4. Has it been used? Search for event 4624 with this name, also on other machines.
5. There is almost no good reason for a hidden account. Escalate, and disable it together with Tier 2.
