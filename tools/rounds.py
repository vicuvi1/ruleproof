"""Run the rules on the five records of "Attack or normal?" and save the records and the answers.

python tools/rounds.py          write results/rounds.json. Needs `ruleproof fetch --all`
python tools/rounds.py --check  fail if a saved record or answer is wrong. Skips machines that are not downloaded
"""

import json
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import yaml

from ruleproof import data, engine, events, score
from ruleproof.rules import required_events

OUT = data.ROOT / "results" / "rounds.json"


def log(item: dict) -> Path | None:
    if "recording" in item:
        return data.recording(item["recording"])
    return next((p for p in data.baseline_files(item["machine"]) if p.name == item["log"]), None)


def play(item: dict) -> dict | None:
    if (path := log(item)) is None:
        return None
    rules = {r.slug: r for second in (False, True) for group in score._rules(second) for r in group}
    pair = [rules[item["early"]], rules[item["rule"]]]
    event = next(e for e in events.read_evtx(path, required_events(pair)) if e["RecordID"] == item["record"])
    said = engine.run([event], pair)
    return {
        "event": {f: event[f] for f in ("Channel", "EventID", "Computer", "RecordID", "Time", *item["fields"])},
        "early": bool(said[item["early"]]),
        "now": bool(said[item["rule"]]),
    }


def main() -> int:
    items = yaml.safe_load((data.ROOT / "data" / "rounds.yml").read_text())
    with ProcessPoolExecutor() as pool:
        played = list(pool.map(play, items))
    if "--check" not in sys.argv:
        if None in played:
            raise SystemExit("Run `ruleproof fetch --all` first.")
        OUT.write_text(json.dumps(played, indent=1) + "\n")
        return 0
    wrong = 0
    for item, new, old in zip(items, played, json.loads(OUT.read_text()), strict=True):
        state = "skipped, not downloaded" if new is None else "up to date" if new == old else "CHANGED"
        wrong += state == "CHANGED"
        print(f"  record {item['record']}: {state}")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
