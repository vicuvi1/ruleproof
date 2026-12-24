# RuleProof

**RuleProof tests Windows detection rules on recorded attacks and on normal computers, so a security team can see what each rule catches, what it misses, and how often it raises a false alarm.**

By **[Victor Barbuta](https://github.com/vicuvi1)**, information security student. Open to SOC analyst and blue team internships. [Portfolio](https://victor-barbuta.vercel.app) | [LinkedIn](https://www.linkedin.com/in/victor-barbuta-a0b69b2b9/)

[![Result of the automatic tests on the main branch](https://github.com/vicuvi1/ruleproof/actions/workflows/test.yml/badge.svg)](https://github.com/vicuvi1/ruleproof/actions/workflows/test.yml)

**[Website](https://vicuvi1.github.io/ruleproof/)** | **[Try it: attack or normal?](https://vicuvi1.github.io/ruleproof/#play)** | **[Write-up](docs/write-up.md)** | **[The 16 rules](docs/rules/README.md)** | **[Four examples](docs/examples.md)** | **[Run it](#run-it-yourself)**

<picture>
  <source media="(max-width: 600px)" srcset="docs/images/results-phone.png">
  <img src="docs/images/results.png" alt="Results for 12 rules. White cells show attacks found in two labs. Most cells for normal machines are empty, but the LSASS rule shows 2,483 and 3,760 alerts on two machines it had never seen.">
</picture>

*White is attacks found. Yellow is alerts on computers where nothing bad happened, so less yellow is better. Striped means there were no logs to test on. Look at the top row: that rule broke.*

**New to this? [Judge five real log records yourself](https://vicuvi1.github.io/ruleproof/#play).** The current rules get four of them right, and their first versions got two.

## What it proves in 30 seconds

- **The rules find real attack techniques.** They run on 278 public attack recordings, down to the exact log record. If a rule misses one it should find, the build fails.
- **Tuning worked.** On three normal machines, the rules went from 1,802 alerts to 5.
- **The queries work in a real SIEM.** In Elasticsearch, every rule returned exactly the same events as my own test engine, out of 339,711.
- **The weakness:** I locked the rules and tried them on data they had never seen. They caught 17 of 29 attacks, and one rule raised 6,246 alerts. I kept that result and wrote [a better version](docs/write-up.md#fixing-the-rule-that-broke).

## Skills used, and where to see them

| Skill | Evidence |
|---|---|
| Detection engineering | [16 Sigma rules](docs/rules/README.md), each with its first draft kept for comparison |
| Log analysis | [Evidence files](cases) that name the exact Sysmon and Security records |
| Alert triage | [First steps for an analyst](docs/rules/impacket-remote-exec.md#what-to-do-first), and ways around the rule, for every rule |
| SIEM | [Every query run in Elasticsearch](results/elastic.json) and compared with a second engine |
| Automation | [Tests on GitHub Actions](https://github.com/vicuvi1/ruleproof/actions) that stop a change if a rule loses an attack or gets noisier |
| Reporting | [A write-up](docs/write-up.md) in plain language, with the failures included |

## One attack, from log to action

**The input.** An attacker with a stolen password uses a toolkit called Impacket to run commands on another computer. This is a public recording of that, made in a test lab.

**What RuleProof finds:**

```console
$ ruleproof scan LM_wmiexec_impacket_sysmon_whoami.evtx --limit 1

CRITICAL  Impacket-style Remote Command Execution  T1047, T1021.002
LM_wmiexec_impacket_sysmon_whoami.evtx, 3 matching events

  record 9826  event 1  IEWIN7  2019-04-30T20:32:51
    Image           C:\Windows\System32\cmd.exe
    CommandLine     cmd.exe /Q /c cd \ 1> \\127.0.0.1\ADMIN$\__1556656369.7 2>&1
    ParentImage     C:\Windows\System32\wbem\WmiPrvSE.exe
    User            IEWIN7\IEUser

  and 2 more

  What to do first
    1. Find the network logon just before it. Its source IP is where the attacker is.
    2. List every command from the same parent. They are typed one at a time.
    3. Assume the account is stolen. Disable it if your process allows.
    4. Search other hosts for the same pattern and the same account.

3 alerts in 1 file, 7 events read
```

**The evidence.** Read the `CommandLine`. It runs a command quietly and writes the answer to a shared folder on the same computer, where the attacker picks it up. The rule looks for that pattern, and nothing on the normal machines did this.

The same rule also runs in Elasticsearch, converted to [this query](queries/elasticsearch/impacket-remote-exec.lucene). This is what it finds in Kibana, the search screen of Elasticsearch:

<picture>
  <source media="(max-width: 600px)" srcset="docs/images/kibana-phone.png">
  <img src="docs/images/kibana.png" alt="Kibana with nine matching events. The suspicious command lines are highlighted in yellow.">
</picture>

*Nine events from three recordings. My own test engine finds the same nine.*

**What to do next.** Follow the four steps in the output. Find where the logon came from, treat the account as stolen, and search the other computers for the same pattern. [The page for this rule](docs/rules/impacket-remote-exec.md) also explains how an attacker could avoid it:

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/images/rule-page-phone-dark.png">
  <source media="(max-width: 600px)" srcset="docs/images/rule-page-phone-light.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/rule-page-dark.png">
  <img src="docs/images/rule-page-light.png" alt="The page for the Impacket rule. It explains the attack in plain words, shows the real log record with the suspicious parts marked, and lists what to do first and how an attacker could avoid the rule.">
</picture>

*The yellow marks show which part of the log gave the attack away.*

**Keep reading:** [all 16 rule pages](docs/rules/README.md), or [four more examples](docs/examples.md), including a false alarm and an attack it misses.

## Two-minute walkthrough: the rule that broke

Writing a detection rule is easy. Knowing whether it works is hard. So I tuned my rules, locked them, and only then tried them on machines they had never seen.

My rule for password theft watches who opens LSASS, the part of Windows that holds the passwords. It had raised 4 alerts before. On the new machines it raised 6,246. Two harmless programs caused almost all of them: Process Explorer and an Avast installer.

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/images/two-versions-phone-dark.png">
  <source media="(max-width: 600px)" srcset="docs/images/two-versions-phone-light.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/two-versions-dark.png">
  <img src="docs/images/two-versions-light.png" alt="Bar chart of LSASS false alarms. Version 1 raised 4 on three tuning machines and 6,246 on four new machines. Version 2 raised 2 on all seven.">
</picture>

I kept that result, and then wrote version 2. Version 1 trusted certain folders. Version 2 looks at how a program asks for the memory. It raised 2 alerts on the same machines and still caught all six LSASS attacks in the second lab. It is not perfect. It was tuned on those machines, it misses four recordings that version 1 caught, and PowerShell remoting can set it off.

> A rule that is quiet on the logs you tuned with has not been tested yet.

**[Read the full write-up](docs/write-up.md)**, about 7 minutes, with every chart and mistake.

## Run it yourself

You need Python 3.11 or newer and Git. The recordings take about 400 MB on disk.

```bash
git clone https://github.com/vicuvi1/ruleproof && cd ruleproof
python -m venv .venv && source .venv/bin/activate
pip install -e . && ruleproof fetch && ruleproof test
```

On Windows, use `.venv\Scripts\activate` instead of the `source` command. Antivirus may complain about the recordings, because they contain traces of attack tools. They are logs, not programs.

![A terminal recording. All rules pass. Then one word is added to a rule, and the test fails and names the three records it lost.](docs/images/break-a-rule.gif)

*Why the exact record numbers matter: one word makes a rule too strict, and the test names the three records it lost.*

| Command | What it does |
|---|---|
| `ruleproof scan file.evtx` | Runs the rules on your own Windows logs |
| `ruleproof holdout` | Scores the rules on the second attack lab |
| `ruleproof next` | Scores the four newer rules |
| `ruleproof measure --all` | Counts alerts on all seven normal machines. Run `ruleproof fetch --all` first (620 MB to download, 9 GB on disk) |
| `ruleproof elastic` | Compares with Elasticsearch. Run `docker compose up -d` first |
| `ruleproof wintrace` | Compares with [WinTrace](https://github.com/vicuvi1/wintrace), my earlier tool. Needs Node.js |
| `ruleproof lab` | Checks attacks you recorded in [your own lab](lab/README.md) |

On 4 cores most of these take under 20 seconds. `measure --all` and `elastic` take one to two minutes.

## How it works

<picture>
  <source media="(max-width: 600px)" srcset="docs/images/architecture-phone.png">
  <img src="docs/images/architecture.png" alt="Diagram. Recordings from two attack labs and seven normal machines go to 16 Sigma rules, each with a file of expected records. The rules run in a Python test engine and in Elasticsearch, which must return the same events. The build fails if a rule loses an attack, matches something new or gets noisier. The results feed the rule pages and tables.">
</picture>

*Every rule runs in two engines. If they disagree, the build fails.*

| Folder | What is in it |
|---|---|
| [`rules/`](rules) | The 12 locked rules, their first drafts, and four newer rules in `rules/next/` |
| [`cases/`](cases) | For each rule: the records it must find, known misses and first steps |
| [`queries/`](queries) | The rules converted for Elasticsearch, Splunk and Microsoft |
| [`results/`](results) | The measured numbers behind every table and picture |
| [`docs/`](docs) | The write-up, a page for each rule, and the examples |
| [`lab/`](lab) | How to record your own attacks in a virtual machine |

## Results for the 12 locked rules

<!-- rules -->
| Rule | ATT&CK | Second lab | Alerts, tuned machines | Alerts, new machines |
|---|---|---:|---:|---:|
| [LSASS memory access](docs/rules/lsass-memory-access.md) | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | 6 of 6 | 4 | 6,246 |
| [Memory dump with trusted tools](docs/rules/lolbin-memory-dump.md) | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | 1 of 1 | 0 | 0 |
| [DCSync](docs/rules/dcsync.md) | [T1003.006](https://attack.mitre.org/techniques/T1003/006/) | 2 of 2 | no logs | no logs |
| [Event log cleared](docs/rules/event-log-cleared.md) | [T1685.005](https://attack.mitre.org/techniques/T1685/005/) | no attack to test | 1 | 7 |
| [Trusted program runs a script](docs/rules/script-proxy-execution.md) | [T1218.005](https://attack.mitre.org/techniques/T1218/005/)<br>[T1218.010](https://attack.mitre.org/techniques/T1218/010/)<br>[T1218.011](https://attack.mitre.org/techniques/T1218/011/)<br>[T1220](https://attack.mitre.org/techniques/T1220/) | 4 of 6 | 0 | 0 |
| [UAC bypass via registry](docs/rules/uac-bypass-registry-hijack.md) | [T1548.002](https://attack.mitre.org/techniques/T1548/002/) | 1 of 1 | 0 | 0 |
| [windir override](docs/rules/user-environment-hijack.md) | [T1548.002](https://attack.mitre.org/techniques/T1548/002/)<br>[T1574.007](https://attack.mitre.org/techniques/T1574/007/) | no attack to test | 0 | 0 |
| [Service runs a shell](docs/rules/service-runs-shell.md) | [T1543.003](https://attack.mitre.org/techniques/T1543/003/)<br>[T1569.002](https://attack.mitre.org/techniques/T1569/002/) | 4 of 6 | 0 | 0 |
| [WMI persistence](docs/rules/wmi-event-subscription.md) | [T1546.003](https://attack.mitre.org/techniques/T1546/003/) | 2 of 2 | no logs | no logs |
| [Hidden local account](docs/rules/hidden-local-account.md) | [T1136.001](https://attack.mitre.org/techniques/T1136/001/)<br>[T1564.002](https://attack.mitre.org/techniques/T1564/002/) | no attack to test | 0 | 1 |
| [Impacket remote execution](docs/rules/impacket-remote-exec.md) | [T1047](https://attack.mitre.org/techniques/T1047/)<br>[T1021.002](https://attack.mitre.org/techniques/T1021/002/) | no attack to test | 0 | 0 |
| [Web or SQL server starts a shell](docs/rules/server-process-spawns-shell.md) | [T1505.003](https://attack.mitre.org/techniques/T1505/003/)<br>[T1190](https://attack.mitre.org/techniques/T1190/) | 1 of 1 | 0 | 0 |
<!-- /rules -->

"Second lab" counts the attacks each rule was made to find, as I judged them. The 17 of 29 above is stricter. It uses the lab's own ATT&CK labels, so it also counts attacks no rule of mine was built for. The four newer rules are in [the write-up](docs/write-up.md#fixing-the-rule-that-broke).

## What this does not prove

- **The attacks are lab recordings.** I did not carry them out, and they are not break-ins at real companies.
- **The normal machines are lab computers.** An office would give a different number of false alarms.
- **Two rules have no false alarm result.** The normal machines never logged the events that the DCSync and WMI rules read.
- **Four rules were only tested on attacks I had already seen,** because the second lab has none for them.
- **Only Elasticsearch was run.** The Splunk and Microsoft queries are converted, not executed. The Elasticsearch index ignores upper and lower case, and yours may need the same setting.
- **I judged the second lab's alerts myself.** My decisions are in `cases/`, and all other matches are counted in [`results/holdout.json`](results/holdout.json).
- **The scripts in `lab/` have never run on Windows.**

## Credits and licences

The recordings are downloaded from their authors and are not copied into this repository:

- [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) by Samir Bousseaden, GPL-3.0 (first attack lab)
- [Security-Datasets](https://github.com/OTRF/Security-Datasets) by the Open Threat Research Forge, MIT (second attack lab)
- [evtx-baseline](https://github.com/NextronSystems/evtx-baseline) by Nextron Systems, Apache-2.0 (normal machines)

Fonts: Archivo and Red Hat Mono, SIL Open Font License. MITRE ATT&CK® is a registered trademark of The MITRE Corporation.

**Built by [Victor Barbuta](https://github.com/vicuvi1) with AI assistance.** The code is under the [MIT licence](LICENSE).
