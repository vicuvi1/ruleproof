"""Command line: ruleproof <command>."""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys
from pathlib import Path

from . import data, engine, events, queries, score, siem
from .rules import load_next, load_rules, required_events

RESULTS = data.ROOT / "results"


def _load(name: str) -> dict:
    return json.loads((RESULTS / f"{name}.json").read_text())


def _save(name: str, result: dict) -> None:
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / f"{name}.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")


def _table(rows: list[tuple], head: tuple) -> None:
    rows = [tuple(f"{c:,}" if isinstance(c, int) else str(c) for c in row) for row in (head, *rows)]
    widths = [max(map(len, column)) for column in zip(*rows, strict=True)]
    for n, row in enumerate(rows):
        print(
            "  " + "  ".join([row[0].ljust(widths[0]), *(c.rjust(w) for c, w in zip(row[1:], widths[1:], strict=True))])
        )
        if not n:
            print("  " + "  ".join("-" * w for w in widths))


def _verdict(problems: list[str], good: str) -> int:
    print()
    for problem in problems:
        print(f"  FAIL  {problem}")
    if not problems:
        print(f"  PASS  {good}")
    return bool(problems)


def fetch(args) -> int:
    print(f"Downloading into {data.CACHE}")
    data.fetch(data.baselines() if args.all else [siem.CLEAN])
    print("\n  Next: ruleproof test")
    return 0


def test(args) -> int:
    result = score.development()
    _table(
        [(s, r["recordings"], r["events"]) for s, r in result["rules"].items()],
        ("rule", "recordings", "events"),
    )
    if args.save and not result["problems"]:
        _save("development", result)
    return _verdict(
        result["problems"],
        f"every expected event was found in {result['recordings']} recordings, and nothing unexpected",
    )


def holdout(args) -> int:
    result = score.holdout()
    for item in result["exam"]:
        mark = "caught" if item["caught_by"] else "MISSED"
        print(f"  {mark}  {'/'.join(item['techniques']):22} {item['title'][:48]:48} {', '.join(item['caught_by'])}")
    caught = sum(bool(i["caught_by"]) for i in result["exam"])
    print(f"\n  {caught} of {len(result['exam'])} attacks caught, in {result['events']:,} events")
    if args.save:
        _save("holdout", result)
    return _verdict(result["problems"], "nothing that was caught before is now missed")


def second(args) -> int:
    result = score.second_round()
    names = data.baselines() if args.all else [siem.CLEAN]
    result["clean"] = score.clean(names, second=True)
    rows = []
    for slug, r in result["rules"].items():
        held, per = next(x for x in load_next() if x.slug == slug).case["heldout"], result["clean"]["rules"][slug]
        total = len(held["caught"]) + len(held["missed"])
        alerts = sum(m["alerts"] for m in per.values())
        rows.append((slug, r["recordings"], f"{len(held['caught'])} of {total}" if total else "none", alerts))
        known = _load("next")["clean"]["rules"][slug] if (RESULTS / "next.json").exists() else {}
        if not args.save and alerts > sum(known.get(name, {}).get("alerts", 0) for name in names):
            result["problems"].append(f"{slug}: {alerts} alerts, which is more than the recorded number")
    _table(rows, ("rule", "first lab", "second lab", f"alerts on {len(names)} clean machine{'s' * (len(names) > 1)}"))
    if args.save and args.all and not result["problems"]:
        _save("next", result)
    return _verdict(result["problems"], "round two matches its recorded results")


def measure(args) -> int:
    names = args.machine or data.baselines(None if args.all else "unseen" if args.unseen else "tuning")
    result = score.clean(names)
    total = sum(m["events"] for m in result["machines"].values())
    print(f"  {total:,} events from {len(result['machines'])} clean machines\n")
    rows = []
    for slug, per in result["rules"].items():
        rows.append(
            (
                slug,
                sum(m["eligible"] for m in per.values()),
                sum(m["draft_alerts"] for m in per.values()),
                sum(m["alerts"] for m in per.values()),
                sum(len(m["sources"]) for m in per.values()),
            )
        )
    _table(rows, ("rule", "events it checks", "draft alerts", "alerts", "distinct sources"))
    problems = []
    if args.save and args.all:
        _save("clean", result)
    else:
        known = _load("clean")["rules"]
        for slug, per in result["rules"].items():
            for name, now in per.items():
                if now["alerts"] > (limit := known[slug][name]["alerts"]):
                    problems.append(f"{slug}: {now['alerts']} alerts on {name}, the recorded number is {limit}")
    return _verdict(problems, "no rule is noisier than its recorded result")


def elastic(args) -> int:
    result = siem.compare(args.url)
    print(f"  Elasticsearch {result['elasticsearch']}, {result['events']:,} events\n")
    rows = [
        (s, r["sqlite"], r["elasticsearch"], "same" if r["same"] else "DIFFERENT") for s, r in result["rules"].items()
    ]
    _table(rows, ("rule", "local", "elasticsearch", "events"))
    if args.save:
        _save("elastic", result)
    problems = [
        f"{s}: only local {r['only_sqlite'][:3]}, only Elasticsearch {r['only_elasticsearch'][:3]}"
        for s, r in result["rules"].items()
        if not r["same"]
    ]
    return _verdict(problems, "both engines returned exactly the same events for every rule")


def compare_wintrace(args) -> int:
    from . import wintrace

    result = wintrace.compare()
    _table(
        [(s, r["recordings"], r["ruleproof"], r["wintrace"]) for s, r in result["rules"].items()],
        ("rule", "recordings of it", "RuleProof", "WinTrace, any alert"),
    )
    print(
        f"\n  Of {result['recordings']} recordings: both alert in {result['both']}, only RuleProof in "
        f"{result['only_ruleproof']}, only WinTrace in {result['only_wintrace']}, neither in {result['neither']}"
    )
    if args.save:
        _save("wintrace", result)
    problems = [] if result == _load("wintrace") else ["the comparison differs from results/wintrace.json"]
    return _verdict(problems, "the comparison matches its recorded results")


def convert(args) -> int:
    from .site import rule_pages, with_table

    print(f"  wrote {queries.write()} queries to queries/")
    for path in (data.ROOT / "README.md", data.ROOT / "docs" / "write-up.md"):
        path.write_text(with_table(path.read_text()))
        print(f"  updated the rule table in {path.name}")
    pages = rule_pages()
    folder = data.ROOT / "docs" / "rules"
    folder.mkdir(exist_ok=True)
    for name, text in pages.items():
        (folder / name).write_text(text)
    print(f"  wrote {len(pages)} files to docs/rules/")
    return 0


SHOW = (
    "Image",
    "SourceImage",
    "TargetImage",
    "GrantedAccess",
    "CallTrace",
    "CommandLine",
    "ParentImage",
    "TargetObject",
    "Details",
    "ServiceName",
    "ImagePath",
    "SubjectUserName",
    "TargetUserName",
    "AccessMask",
    "Properties",
    "User",
    "Name",
    "Destination",
)


def _some(count: int, what: str) -> str:
    return f"{count:,} {what}{'s' * (count != 1)}"


def _find(path: Path) -> list[Path]:
    """The files to scan. A name on its own also finds that recording among the downloaded ones."""
    if path.is_dir():
        return sorted(path.rglob("*.evtx"))
    if path.exists():
        return [path]
    if path.name == str(path):
        for folder in (data.CACHE / "development", data.HOLDOUT / "windows"):
            if found := sorted(folder.rglob(glob.escape(path.name))):
                return found[:1]
    raise SystemExit(f"There is no file {path}. To use a recording from this project, run `ruleproof fetch` first.")


def scan(args) -> int:
    """Run the rules on any EVTX file or folder and explain each alert."""
    newer = load_next()  # version 2 replaces the locked version 1 when you scan your own logs
    old = {r.slug.removesuffix("-v2") for r in newer}
    rules, alerts = [r for r in load_rules() if r.slug not in old] + newer, 0
    keep = required_events(rules)
    colour = sys.stdout.isatty() or "FORCE_COLOR" in os.environ
    bold, red, dim, off = ("\033[1m", "\033[31m", "\033[2m", "\033[0m") if colour else ("",) * 4
    paths = [p for a in args.path for p in _find(a)]
    stats: dict = {}
    for path in paths:
        reader = events.read_otrf(path, stats) if path.suffix == ".zip" else events.read_evtx(path, keep, stats)
        for slug, found in engine.run(reader, rules).items():
            if not found:
                continue
            rule = next(r for r in rules if r.slug == slug)
            alerts += len(found)
            print(
                f"\n{red}{bold}{rule.raw['level'].upper()}{off}  {bold}{rule.title}{off}  {', '.join(rule.techniques)}"
            )
            print(f"{dim}{path.name}, {_some(len(found), 'matching event')}{off}")
            for event in found[: args.limit]:
                print(
                    f"\n  record {event['RecordID']}  event {event['EventID']}  {event['Computer']}  {event['Time'][:19]}"
                )
                for name in SHOW:
                    if event.get(name):
                        value = re.sub(r"\s*\n\s*", " ", event[name]).strip()
                        print(
                            f"    {dim}{name:16}{off}{value[: args.width] + ('...' if len(value) > args.width else '')}"
                        )
            if len(found) > args.limit:
                print(f"\n  and {len(found) - args.limit} more")
            print(f"\n  {bold}What to do first{off}")
            for step, text in enumerate(rule.case["triage"], 1):
                print(f"    {step}. {text}")
    read = _some(stats.get("events", 0), "event")
    print(f"\n{_some(alerts, 'alert') if alerts else 'No alerts'} in {_some(len(paths), 'file')}, {read} read")
    if not alerts:
        print("That does not prove the logs are clean. It only means that none of these rules matched.")
    return 0


def lab(args) -> int:
    """Check your own recordings against the ten attacks in lab/atomic-tests.json."""
    paths = sorted(args.folder.rglob("*.evtx"))
    if not paths:
        raise SystemExit(f"There are no .evtx files in {args.folder}. See lab/README.md for how to record them.")
    tests = json.loads((data.ROOT / "lab" / "atomic-tests.json").read_text())["tests"]
    wanted = {t["rule"] for t in tests}
    rules = [r for r in load_rules() + load_next() if r.slug in wanted]
    keep = required_events(rules)
    rows = [event for path in paths for event in events.read_evtx(path, keep)]
    seen, found = {(e["Channel"], e["EventID"]) for e in rows}, engine.run(rows, rules)
    table, silent = [], []
    for test in tests:
        rule = next(r for r in rules if r.slug == test["rule"])
        records = [str(e["RecordID"]) for e in found[rule.slug]]
        if records:
            outcome = "alert, record " + ", ".join(records[:3]) + (" ..." if len(records) > 3 else "")
        elif seen & required_events([rule]):
            outcome = "NO ALERT"
        else:
            outcome = "not tested, no such events in the logs"
        if not records:
            silent.append(f"{rule.slug}: {outcome}")
        table.append((rule.slug, test["technique"], outcome))
    _table(table, ("rule", "test", "result"))
    return _verdict(silent, "every attack you ran raised its alert")


def site(args) -> int:
    from .site import build

    print(f"  wrote {build(args.out)} pages to {args.out}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="ruleproof", description="Prove detection rules on real recordings.")
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name, func, help_text, save=False):
        sub = commands.add_parser(name, help=help_text)
        sub.set_defaults(func=func)
        if save:
            sub.add_argument("--save", action="store_true", help="update the results/ folder")
        return sub

    sub = command("fetch", fetch, "download the public recordings")
    sub.add_argument("--all", action="store_true", help="also all seven clean machines (620 MB, 9 GB unpacked)")
    command("test", test, "check every rule against 278 attack recordings", save=True)
    command("holdout", holdout, "score the rules on a second lab they were not written for", save=True)
    sub = command("measure", measure, "count alerts on normal machines", save=True)
    sub.add_argument("--all", action="store_true", help="all seven machines")
    sub.add_argument("--machine", action="append", choices=data.baselines(), help="only this machine")
    sub.add_argument("--unseen", action="store_true", help="only the four that were not used for tuning")
    sub = command("next", second, "check the round two rules, written after the locked test", save=True)
    sub.add_argument("--all", action="store_true", help="on all seven clean machines")
    sub = command("elastic", elastic, "compare with a running Elasticsearch", save=True)
    sub.add_argument("--url", default="http://localhost:9200")
    command("wintrace", compare_wintrace, "compare with WinTrace, an earlier project (needs Node.js)", save=True)
    command("convert", convert, "write the Elasticsearch and Splunk queries and the rule tables")
    sub = command("scan", scan, "run the rules on your own EVTX files")
    sub.add_argument("path", type=Path, nargs="+")
    sub.add_argument("--limit", type=int, default=3, help="events to print per rule")
    sub.add_argument("--width", type=int, default=150, help="characters to print per field")
    sub = command("lab", lab, "check the attacks you recorded yourself, see lab/README.md")
    sub.add_argument("folder", type=Path, nargs="?", default=data.ROOT / "lab" / "captures")
    sub = command("site", site, "build the website from results/")
    sub.add_argument("--out", type=Path, default=data.ROOT / "_site")
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
