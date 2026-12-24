# RuleProof

**12 detection rules for Windows attacks. Each one is tested on recordings of real attack techniques and on normal computers, and the failures are left in.**

[**See the results website**](https://vicuvi1.github.io/ruleproof/)

![Results table for 12 rules. Most cells for normal machines are empty. The LSASS rule shows 2,483 and 3,760 alerts on two machines it had never seen.](docs/images/results.png)

*White is attacks found. Yellow is alerts on computers where nothing bad was happening, so less yellow is better. Striped means there were no logs to test on.*

## In 30 seconds

A detection rule tells a security team when something looks like an attack. Writing one is easy. Knowing whether it works is the hard part, so I built a way to measure it.

- **It finds real attacks.** Every rule is checked against 278 recordings of real attack techniques, down to the exact log record.
- **It stays quiet.** Tuning took the rules from 1,802 alerts to 5 on three normal machines.
- **It was tested fairly.** I locked the rules, then tried four more machines and a second attack lab. They caught 17 of 29 attacks there.
- **It shows what broke.** One rule raised 6,246 alerts on the new machines. That result stays in.
- **It got better.** [Version 2 of that rule](#round-two-fix-what-broke) went from 6,250 alerts to 2 on the same seven machines, and still catches 6 of 6 attacks in the second lab.

## One attack, from log to action

An attacker with a stolen password can use a toolkit called Impacket to run commands on another computer. To read the answer, Impacket saves it to a hidden shared folder on that computer, then downloads it. That leaves an odd command in the logs:

```
cmd.exe /Q /c whoami /all 1> \\127.0.0.1\ADMIN$\__1556656369.7 2>&1
```

In plain words: run `whoami /all` quietly, and write everything it says to a share on this same machine. Normal software does not do this, so [the rule](rules/impacket-remote-exec.yml) looks for exactly that:

```yaml
detection:
  selection:
    CommandLine|contains|all:
      - '/Q /c '
      - '\\\\127.0.0.1\\'
      - '2>&1'
  condition: selection
```

Run it on a recording and you get the evidence and the first steps of the investigation:

![Terminal output. A critical alert for Impacket with three matching records, their command lines, and four steps to take first.](docs/images/terminal.png)

The same rule, converted for Elasticsearch and running in Kibana. It finds 9 events across three recordings, the same 9 my own test engine finds:

![Kibana Discover showing the converted query and nine matching events with the suspicious command lines highlighted.](docs/images/kibana.png)

## What testing taught me

### 1. A quiet rule can still be a bad rule

Attackers steal passwords by reading the memory of a Windows process called LSASS. My rule for this raised 4 alerts on the machines I tuned on. On four new machines it raised 6,246.

![Bar chart. Process Explorer caused 3,750 LSASS alerts, an Avast installer 2,379, and 16 other programs 121 together.](docs/images/finding-lsass.png)

Two harmless programs caused 98% of them, and neither was on my tuning machines. If I had tested only on the logs I tuned with, I would have called this rule finished. That result stays as it is. I fixed the rule afterwards, as [a separate version](#round-two-fix-what-broke), so the first test still means something.

### 2. The noisy version also missed more

Some attacks change which program Windows opens for a link type, so that it starts as administrator. The first draft watched for any change like that:

```yaml
TargetObject|contains: '\shell\open\command'     # 4,970 false alerts, 2 attacks missed
```

Normal installers do the same thing. The final rule looks only in the user's own settings, at a short list of keys known to be abused. On the same seven machines it raised **0 false alerts**, and it finds the two attacks the draft missed. Both versions are in the repo: [draft](rules/drafts/uac-bypass-registry-hijack.yml) and [final](rules/uac-bypass-registry-hijack.yml).

### 3. Zero alerts can mean zero logs

The DCSync rule has never raised a false alert. It sounds perfect, but the seven normal machines contain **0** events of the type it reads. That is not a good result, it is no result. RuleProof counts how many events each rule could check, and marks these cells as untested.

### 4. A query can look right and never work

I converted the rules for Microsoft Defender. For the UAC rule, the converter gave me this with no error:

```kusto
RegistryKey =~ "HKEY_USERS*"
```

In that language `=~` means "equals", so the `*` is just a star, and no registry key contains one. The query would run every day and never find anything. [The converter script](tools/convert_kql.py) now rejects queries like this and builds a different one for Sentinel. Ten of the 12 rules have a usable Microsoft version, and [the reasons for the rest](results/kql.json) are saved.

## Round two: fix what broke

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
| [LSASS memory access, version 2](rules/next/lsass-memory-access-v2.yml) | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | 9 | 6 of 6 | 6,250 | 2 |
| [Suspicious scheduled task](rules/next/scheduled-task-creation.yml) | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | 5 | 3 of 4 | 32 | 6 |
| [PsExec, even when renamed](rules/next/psexec-named-pipe.yml) | [T1021.002](https://attack.mitre.org/techniques/T1021/002/)<br>[T1569.002](https://attack.mitre.org/techniques/T1569/002/) | 2 | 1 of 1 | 0 | 0 |
| [BITS job starts a program](rules/next/bits-job-persistence.yml) | [T1197](https://attack.mitre.org/techniques/T1197/) | 3 | no attack to test | 547 | 0 |
<!-- /next -->

![Results for the four round two rules on two attack labs and seven normal machines.](docs/images/round-two.png)

This is a weaker test than the first one. I had already seen all seven normal machines, so only the second lab is new data here. Version 2 also misses four recordings in the first lab that version 1 caught. I think that is a good trade, because nobody keeps a rule switched on that raises 6,246 alerts.

The second lab also showed where version 2 is still noisy. It raised 16 more alerts there, outside the six attacks: nine from PowerShell remoting, six from an Azure log collector and one from PowerShell in a password theft recording. PowerShell and .NET compile code in memory, which looks like injected code to this rule. The clean machines did not show this.

## What it misses

![One dot for each recording from the second lab. 17 are filled and 12 are empty. Most empty dots are remote execution.](docs/images/finding-missed.png)

Eleven of the 12 misses are remote execution. My rule finds one toolkit, and this lab used two others. Having a rule for a technique is not the same as covering it, and a coverage chart alone would have hidden this.

## The 12 locked rules

Each page on the website shows a real alert, how to investigate it, how an attacker could avoid the rule, and every recording it was tested on.

<!-- rules -->
| Rule | ATT&CK | Second lab | Alerts, tuned machines | Alerts, new machines |
|---|---|---:|---:|---:|
| [LSASS memory access](rules/lsass-memory-access.yml) | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | 6 of 6 | 4 | 6,246 |
| [Memory dump with trusted tools](rules/lolbin-memory-dump.yml) | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | 1 of 1 | 0 | 0 |
| [DCSync](rules/dcsync.yml) | [T1003.006](https://attack.mitre.org/techniques/T1003/006/) | 2 of 2 | no logs | no logs |
| [Event log cleared](rules/event-log-cleared.yml) | [T1685.005](https://attack.mitre.org/techniques/T1685/005/) | no attack to test | 1 | 7 |
| [Trusted program runs a script](rules/script-proxy-execution.yml) | [T1218.005](https://attack.mitre.org/techniques/T1218/005/)<br>[T1218.010](https://attack.mitre.org/techniques/T1218/010/)<br>[T1218.011](https://attack.mitre.org/techniques/T1218/011/)<br>[T1220](https://attack.mitre.org/techniques/T1220/) | 4 of 6 | 0 | 0 |
| [UAC bypass via registry](rules/uac-bypass-registry-hijack.yml) | [T1548.002](https://attack.mitre.org/techniques/T1548/002/) | 1 of 1 | 0 | 0 |
| [windir override](rules/user-environment-hijack.yml) | [T1548.002](https://attack.mitre.org/techniques/T1548/002/)<br>[T1574.007](https://attack.mitre.org/techniques/T1574/007/) | no attack to test | 0 | 0 |
| [Service runs a shell](rules/service-runs-shell.yml) | [T1543.003](https://attack.mitre.org/techniques/T1543/003/)<br>[T1569.002](https://attack.mitre.org/techniques/T1569/002/) | 4 of 6 | 0 | 0 |
| [WMI persistence](rules/wmi-event-subscription.yml) | [T1546.003](https://attack.mitre.org/techniques/T1546/003/) | 2 of 2 | no logs | no logs |
| [Hidden local account](rules/hidden-local-account.yml) | [T1136.001](https://attack.mitre.org/techniques/T1136/001/)<br>[T1564.002](https://attack.mitre.org/techniques/T1564/002/) | no attack to test | 0 | 1 |
| [Impacket remote execution](rules/impacket-remote-exec.yml) | [T1047](https://attack.mitre.org/techniques/T1047/)<br>[T1021.002](https://attack.mitre.org/techniques/T1021/002/) | no attack to test | 0 | 0 |
| [Web or SQL server starts a shell](rules/server-process-spawns-shell.yml) | [T1505.003](https://attack.mitre.org/techniques/T1505/003/)<br>[T1190](https://attack.mitre.org/techniques/T1190/) | 1 of 1 | 0 | 0 |
<!-- /rules -->

"Second lab" counts the attacks each rule was made to find, as I judged them. The 17 of 29 above is stricter: it uses the lab's own ATT&CK labels, so it also counts attacks no rule of mine was built for.

![The DCSync rule page. It explains the attack in plain words and shows the real log record with the important parts marked.](docs/images/rule-page.png)

*The page for DCSync, an attack where someone pretends to be a domain controller and asks for everyone's password hashes.*

## How it works

![Three steps: tune the rules, lock them, try unseen data. Below: checked in a real SIEM.](docs/images/how-it-works.png)

The rules are written in [Sigma](https://sigmahq.io), a format that converts to many security tools. A Python program reads the recordings, runs the rules and compares every match with a list of expected record numbers. The build fails if a rule misses one, or matches anything that is not on the list.

| Folder | What is in it |
|---|---|
| [`rules/`](rules) | The 12 locked rules, their first drafts, and round two in `rules/next/` |
| [`cases/`](cases) | For each rule: expected records, known misses, investigation steps |
| [`queries/`](queries) | The same rules for Elasticsearch, Splunk and Microsoft |
| [`results/`](results) | The measured numbers used on the website and in this file |
| [`lab/`](lab) | How to record your own attacks in a safe virtual machine |

## Run it yourself

You need Python 3.11 or newer and Git.

```bash
git clone https://github.com/vicuvi1/ruleproof && cd ruleproof
python -m venv .venv && source .venv/bin/activate
pip install -e .
ruleproof fetch      # downloads the public recordings
ruleproof test       # checks all 12 rules on 278 recordings
```

On Windows, use `.venv\Scripts\activate` instead of the `source` command. The recordings contain traces of real attack tools, so antivirus may complain about them. They are logs, not programs.

| Command | What it does |
|---|---|
| `ruleproof scan file.evtx` | Runs the rules on your own Windows logs |
| `ruleproof holdout` | Scores the rules on the second lab |
| `ruleproof measure` | Counts alerts on normal machines. Run `ruleproof fetch --all` first (620 MB, 9 GB unpacked) |
| `ruleproof next` | Scores the round two rules |
| `ruleproof elastic` | Compares with Elasticsearch. Start it with `docker compose up -d` |
| `ruleproof site` | Builds the website |

## What this does not prove

- The attacks are real techniques recorded in test labs, not break-ins at real companies.
- The normal machines are lab computers, not an office. The real number of false alerts would be different.
- Four rules have no matching attack in the second lab, so their attack side was only tested on recordings I had already seen.
- Only Elasticsearch was tested live, with the field names its own log shipper uses and an index that ignores upper and lower case. The Splunk and Microsoft queries were converted but never run.
- I read the second lab's alerts and decided which ones were about the attack. Those decisions are in `cases/`, and all other matches are counted in [`results/holdout.json`](results/holdout.json).
- I did not carry out these attacks. The recordings are public, and the authors are credited below.

## Credits

The recordings are downloaded from their authors and are not copied into this repository:

- [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) by Samir Bousseaden, GPL-3.0
- [Security-Datasets](https://github.com/OTRF/Security-Datasets) by the Open Threat Research Forge, MIT
- [evtx-baseline](https://github.com/NextronSystems/evtx-baseline) by Nextron Systems, Apache-2.0

Fonts: Archivo and Red Hat Mono, SIL Open Font License. MITRE ATT&CK® is a registered trademark of The MITRE Corporation.

Built by Victor Barbuta with AI assistance. The code is under the [MIT licence](LICENSE).
