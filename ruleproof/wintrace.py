"""Run WinTrace, an earlier project, on the same recordings and compare what each one finds.

The comparison is generous to WinTrace: any of its alerts counts, whatever it is about. A cleared log is the one
exception, because the people who made the recordings often cleared the log themselves just before starting.
"""

from __future__ import annotations

import json
import os
import subprocess
from concurrent.futures import ThreadPoolExecutor

from . import data
from .rules import load_next, load_rules

CLEARED = "log_cleared"  # the name WinTrace gives this alert
CLEARED_RULE = "event-log-cleared"  # and the rule here that does the same


def alerts(name: str) -> list[dict]:
    """What WinTrace reports for one recording."""
    done = subprocess.run(
        ["node", str(data.CACHE / "wintrace" / "cli.js"), str(data.recording(name)), "--json"],
        capture_output=True,
        text=True,
        timeout=300,
    )
    if done.returncode:
        raise SystemExit(f"WinTrace failed on {name}: {done.stderr[-500:]}")
    return json.loads(done.stdout)


def compare() -> dict:
    data.fetch_git("wintrace")
    names = data.recordings()
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        found = dict(zip(names, pool.map(alerts, names), strict=True))
    cited = {n: {str(e["recordId"]) for a in items for e in a["evidence"]} for n, items in found.items()}
    kinds = {n: {a["rule"] for a in items} for n, items in found.items()}

    newer = load_next()
    replaced = {r.slug.removesuffix("-v2") for r in newer}
    rules, ours = {}, set()
    for rule in [r for r in load_rules() if r.slug not in replaced] + newer:
        records = {d["recording"]: d["records"] for d in rule.case["development"]}
        missed = {d["recording"] for d in rule.case["development_missed"]} - set(records)
        if rule.slug != CLEARED_RULE:
            ours |= set(records)
        wanted = {CLEARED} if rule.slug == CLEARED_RULE else None
        alerted = {n for n in [*records, *missed] if (kinds[n] & wanted if wanted else kinds[n] - {CLEARED})}
        rules[rule.slug] = {
            "recordings": len(records) + len(missed),
            "ruleproof": len(records),
            "wintrace": len(alerted),
            "only_wintrace": sorted(alerted - set(records)),
            "events": sum(map(len, records.values())),
            "events_wintrace_cites": sum(str(r) in cited[n] for n, ids in records.items() for r in ids),
        }
    theirs = {n for n in names if kinds[n] - {CLEARED}}
    return {
        "commit": data.sources()["wintrace"]["commit"],
        "recordings": len(names),
        "both": len(ours & theirs),
        "only_ruleproof": len(ours - theirs),
        "only_wintrace": len(theirs - ours),
        "neither": len(set(names) - ours - theirs),
        "only_wintrace_alerts": {
            kind: sum(kind in kinds[n] for n in theirs - ours)
            for kind in sorted({k for n in theirs - ours for k in kinds[n]} - {CLEARED})
        },
        "rules": rules,
    }
