# attack

After an attack, someone with administrator rights can empty the Security log to hide what happened. This takes one
command (`wevtutil cl Security`) or two clicks in Event Viewer.

# logs

Windows records the clearing itself. Event 1102 is the first entry in the new, empty log and it names the account.

# tuning

There is nothing to tune. In more than six million clean events the Security log was cleared once, by
`Administrator` on a lab machine. An exclusion for administrators would remove the whole point, because only
administrators can do this. So the first and the final version are the same.

The surprise was in the attack recordings. Many of them **start** with event 1102, because the author cleared the log
before recording. The rule fires on all of them, and it is right. I list them separately and do not count them as
caught attacks. Otherwise this rule would look far better than it is.

# evasion

- Clear another log. The System log writes event 104 instead, and the rule misses it.
- Stop the event log service or suspend its threads. Then nothing new is written and nothing is cleared.
- Delete single records from the file with a special tool. No event 1102 appears.

The best protection is to send events to a SIEM immediately. Then clearing the local log hides nothing.

# triage

1. Who cleared it? `SubjectUserName` and `SubjectLogonId` are in the event.
2. Is there a change ticket, a new machine or a known maintenance job at that time?
3. Look in the SIEM at the last hour **before** the clearing, on the same host. That is what someone wanted to hide.
4. Search for the same account on other machines.
5. Without a good explanation, escalate. Clearing logs is almost never the first step of an attack.
