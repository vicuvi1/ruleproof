# What testing taught me

The longer story behind the [README](../README.md). Every number comes from the files in [`results/`](../results), and the commands in the README produce them again.

## 1. A quiet rule can still be a bad rule

Attackers steal passwords by reading the memory of a Windows process called LSASS. My rule for this raised 4 alerts on the machines I tuned on. On four new machines it raised 6,246.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/finding-lsass-dark.png">
  <img src="images/finding-lsass-light.png" alt="Bar chart. Process Explorer caused 3,750 LSASS alerts, an Avast installer 2,379, and 16 other programs 121 together.">
</picture>

*Two harmless programs caused 98% of the alerts, and neither had raised one on my tuning machines.*

If I had tested only on the logs I tuned with, I would have called this rule finished.

## 2. The noisy version also missed more

Some attacks change which program Windows opens for a link type, so that it starts as administrator. The first draft watched for any change like that:

```yaml
TargetObject|contains: '\shell\open\command'     # 4,970 false alarms, 2 attacks missed
```

Normal installers do the same thing. The final rule looks only in the user's own settings, at a short list of keys known to be abused. On the same seven machines it raised no false alarms, and it finds the two attacks the draft missed. Compare the [draft](../rules/drafts/uac-bypass-registry-hijack.yml) with the [final rule](../rules/uac-bypass-registry-hijack.yml).

## 3. Zero alerts can mean zero logs

The DCSync rule has never raised a false alarm. It sounds perfect, but the seven normal machines contain **0** events of the type it reads. That is not a good result, it is no result. RuleProof counts how many events each rule could check, and marks these cells as untested.

## 4. A query can look right and never work

I converted the rules for Microsoft Defender. For the UAC rule, the converter gave me this with no error:

```kusto
RegistryKey =~ "HKEY_USERS*"
```

In that language `=~` means "equals", so the `*` is just a star, and no registry key contains one. The query would run every day and never find anything. [The converter script](../tools/convert_kql.py) now rejects queries like this and builds a different one for Sentinel. Ten of the 12 rules have a usable Microsoft version, and [the reasons for the rest](../results/kql.json) are saved.

## 5. Fixing the rule that broke

The locked result stays as it is. The fix is a separate version, so the first test still means something.

Version 1 of the LSASS rule trusted certain folders. Version 2 trusts nobody by name, because an attacker can copy a name. It looks at how the program asked for the memory. Normal software goes in through a Windows file called `ntdll.dll`, and password stealers often do not:

```
SourceImage   C:\Users\administrator\Desktop\x64\Outflank-Dumpert.exe
TargetImage   C:\Windows\system32\lsass.exe
CallTrace     C:\Users\administrator\Desktop\x64\Outflank-Dumpert.exe+134da|...
```

The call trace starts inside the tool itself, so it skipped Windows on the way in. Three new rules came with this round:

<!-- next -->
| Rule | ATT&CK | First lab | Second lab | Alerts before | Alerts after |
|---|---|---:|---:|---:|---:|
| [LSASS memory access, version 2](rules/lsass-memory-access-v2.md) | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | 9 | 6 of 6 | 6,250 | 2 |
| [Suspicious scheduled task](rules/scheduled-task-creation.md) | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | 5 | 3 of 4 | 32 | 6 |
| [PsExec, even when renamed](rules/psexec-named-pipe.md) | [T1021.002](https://attack.mitre.org/techniques/T1021/002/)<br>[T1569.002](https://attack.mitre.org/techniques/T1569/002/) | 2 | 1 of 1 | 0 | 0 |
| [BITS job starts a program](rules/bits-job-persistence.md) | [T1197](https://attack.mitre.org/techniques/T1197/) | 3 | no attack to test | 547 | 0 |
<!-- /next -->

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="images/round-two-phone-dark.png">
  <source media="(max-width: 600px)" srcset="images/round-two-phone-light.png">
  <source media="(prefers-color-scheme: dark)" srcset="images/round-two-dark.png">
  <img src="images/round-two-light.png" alt="Results for the four newer rules on two attack labs and seven normal machines. Only three cells show alerts: 2, 1 and 5.">
</picture>

*Much less yellow than the first table. But these machines were used for tuning this time, so this is a weaker test.*

It is weaker for three reasons:

- I had already seen all seven normal machines, so only the second lab is new data here.
- Version 2 misses four recordings in the first lab that version 1 caught. [Example 4](examples.md#4-a-password-theft-that-looks-normal) shows one.
- In the second lab it also raised 16 alerts outside the six password theft attacks. Nine came from PowerShell remoting ([example 3](examples.md#3-someone-lists-the-running-programs)) and six from an Azure log collector.

I think it is a good trade. Nobody keeps a rule switched on that raises 6,246 alerts.

## 6. A rule for a technique does not cover the technique

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/finding-missed-dark.png">
  <img src="images/finding-missed-light.png" alt="One dot for each recording from the second lab. 17 are filled and 12 are empty. Most empty dots are remote execution.">
</picture>

*Eleven of the 12 misses are remote execution. My rule finds one toolkit, and this lab used two others.*

A coverage chart alone would have hidden this. That is why this one shows how many attacks were caught in the second lab, not only that a rule exists:

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="images/coverage-phone-dark.png">
  <source media="(max-width: 600px)" srcset="images/coverage-phone-light.png">
  <source media="(prefers-color-scheme: dark)" srcset="images/coverage-dark.png">
  <img src="images/coverage-light.png" alt="ATT&CK coverage by tactic. 20 techniques. Filled boxes caught every recording in the second lab. Windows admin shares caught 1 of 7 and WMI 1 of 6. Seven techniques were only tested in the first lab.">
</picture>

*Even a filled box often means one recording. There are no rules for discovery, collection, command and control, exfiltration or impact.* You can open the same coverage in [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) with [this layer file](rules/attack-navigator-layer.json).

## Compared with my earlier tool

[WinTrace](https://github.com/vicuvi1/wintrace) is a Windows log tool I built before this. I ran it on the same 278 recordings with `ruleproof wintrace`:

| | Recordings |
|---|---:|
| Both raised an alert | 22 |
| Only RuleProof | 38 |
| Only WinTrace | 28 |
| Neither | 190 |

- **RuleProof finds more of what it was built for.** WinTrace raised no alert in any of the recordings for the UAC, Impacket and PsExec rules.
- **WinTrace notices other things,** such as programs added to startup and logons with a stolen password hash.
- **WinTrace alerts on more LSASS recordings:** 12 of 14, against 9 for version 2 of my rule.

The comparison is not neutral. I wrote these rules while looking at these recordings, which helps RuleProof. Any WinTrace alert counts as a hit, whatever it is about, which helps WinTrace. A cleared log is left out of the counts above, because the people who made the recordings often cleared the log themselves. I did not measure WinTrace's false alarms.
