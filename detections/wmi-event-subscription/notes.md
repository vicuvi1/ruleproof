# attack

WMI can wait for something to happen and then react. A subscription has three parts: a **filter** (what to wait for, for example
*five minutes after start*), a **consumer** (what to do) and a **binding** that connects them. An attacker creates one that starts a
program. It survives a restart, runs as SYSTEM, and there is no entry in the usual autostart places.

# logs

Sysmon writes event 19 for the filter, 20 for the consumer and 21 for the binding. The consumer is the interesting part,
because it contains the command or the script.

# tuning

The first version fired on every one of these events. In the recordings that gives up to six alerts for one test, and half
of them are the clean-up. The final rule fires on the consumer and on the binding, only for the two consumer types that can run code, and
not when a subscription is deleted.

**I could not measure false positives.** The clean logs contain no events 19, 20 or 21. Real companies use management software
that creates such subscriptions, so a new environment needs a baseline first.

# evasion

- Use a consumer type that runs no command itself, for example one that writes a file which something else starts.
- Create the subscription in another WMI namespace. I did not test whether Sysmon reports that.
- Turn off WMI events in the Sysmon configuration. Many public configurations contain them, but not all.

# triage

1. Read `Destination`. It holds the command or the whole script. Look for web addresses, encoded text and file paths.
2. Check `User`. Is it an administrator or a management system that you know?
3. List all subscriptions on the host, for example with Autoruns (tab *WMI*), and compare them with a similar machine.
4. Look for child processes of `wmiprvse.exe` or `scrcons.exe`. They show whether it already ran.
5. If nobody can explain it, escalate. Save the subscription before someone deletes it, because it is evidence.
