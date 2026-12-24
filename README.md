# ruleproof

Detection rules for Windows that have to prove themselves: each one must catch a real recorded attack,
and its false positives are measured on clean Windows logs.

**Work in progress.** The first rule is finished end to end:
[LSASS memory read by a suspicious caller](detections/lsass-memory-access/README.md).

Built with AI assistance. The attack recordings are public datasets made by other people
([EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES), GPL-3.0). This project did not run
those attacks and does not redistribute the files.
