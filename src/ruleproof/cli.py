"""Command line entry point: ``ruleproof <command>``."""

from __future__ import annotations

import argparse
import sys
import time

from . import build, data, scan, siem, verify
from .proof import all_detections


def _report(problems: list[str], success: str) -> int:
    for problem in problems:
        print(f"FAIL  {problem}")
    if not problems:
        print(f"OK    {success}")
    return 1 if problems else 0


def _table(results: dict) -> None:
    print(f"\n{'detection':<30}{'tune':>8}{'held out':>10}{'in scope':>12}{'before':>8}{'after':>7}{'limit':>7}")
    for d in results["detections"]:
        a, c = d["attack"], d["clean"]
        tune = f"{a['tune']['recordings_caught']}/{a['tune']['recordings']}"
        held = f"{a['holdout']['recordings_caught']}/{a['holdout']['recordings']}" if a["holdout"]["recordings"] else "-"
        print(
            f"{d['slug']:<30}{tune:>8}{held:>10}{c['in_scope']:>12,}{c['before']:>8,}{c['after']:>7}{d['false_positive_limit']['full']:>7}"
        )
    print()


def cmd_fetch(args) -> int:
    data.fetch_attack()
    for archive in data.clean_archives(args.clean):
        data.fetch_clean(archive)
    print("OK    datasets downloaded and checksums verified")
    return 0


def _run(which: str, use_siem: bool) -> tuple[dict | None, list[str]]:
    started = time.time()
    root = data.fetch_attack()
    problems = []
    for d in all_detections():  # quick checks first: do the cited records and fields exist?
        problems += verify.check_labels(d, root)
        verify.evidence(d, root)
    if problems:
        return None, problems
    siem_report = None
    if use_siem:
        print(f"starting {siem.IMAGE} in Docker", flush=True)
        siem_report = {"version": siem.up()}
        siem.prepare()
    with scan.pool() as executor:
        attack = scan.scan_attack(executor, load=use_siem)
        print(f"scanned {sum(r['events'] for r in attack.values()):,} events in {len(attack)} attack recordings", flush=True)
        clean = scan.scan_clean(which, executor, load=use_siem)
    if siem_report:
        siem_report["attack_events"] = sum(r["indexed"] for r in attack.values())
        siem_report["clean_events_in_scope"] = sum(r["indexed"] for r in clean.values())
        siem.check_counts(siem_report["attack_events"], siem_report["clean_events_in_scope"])
        siem_report["rules"] = siem.compare(attack, clean)
    for d in all_detections():
        problems += verify.check_attack(d, attack)
        problems += verify.check_clean(d, clean, which)
        for name, outcome in (siem_report or {}).get("rules", {}).get(d.slug, {}).items():
            if name != "plain_mapping" and not outcome["identical"]:
                problems.append(f"{d.slug}: Elasticsearch and the local harness disagree ({name}): {outcome}")
    results = verify.build_results(attack, clean, siem_report)
    _table(results)
    print(f"finished in {time.time() - started:.0f} s")
    return results, problems


def cmd_test(args) -> int:
    if args.write and (args.clean != "full" or not args.siem):
        raise SystemExit("--write needs --clean full --siem: published numbers come from the full run")
    results, problems = _run(args.clean, args.siem)
    if results is None:
        return _report(problems, "")
    if args.write:
        if not problems:
            verify.write_results(results)
    else:
        problems += verify.compare_with_published(results)
    return _report(problems, "all rules match exactly their listed records and stay within their false-positive limits")


def cmd_build(args) -> int:
    problems = build.write_generated(check=args.check)
    print("site written to", build.build_site())
    return _report(problems, "generated pages, queries, chart and Navigator layer are up to date")


def cmd_siem(args) -> int:
    if args.action == "up":
        print("Elasticsearch", siem.up(), "at", siem.URL)
    else:
        siem.down()
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(prog="ruleproof", description=__doc__)
    sub = parser.add_subparsers(required=True)

    def add(name, func, text):
        p = sub.add_parser(name, help=text, description=text)
        p.set_defaults(func=func)
        return p

    p = add("fetch", cmd_fetch, "Download the pinned datasets and verify their checksums")
    p.add_argument("--clean", choices=["none", "subset", "full"], default="subset")
    p = add("test", cmd_test, "Run every rule on the attack recordings and the clean logs")
    p.add_argument("--clean", choices=["none", "subset", "full"], default="subset")
    p.add_argument("--siem", action="store_true", help="also load the events into Elasticsearch and compare")
    p.add_argument("--write", action="store_true", help="update results/results.json (full run only)")
    p = add("build", cmd_build, "Generate the pages, converted queries, chart, Navigator layer and website")
    p.add_argument("--check", action="store_true", help="fail if a committed generated file is out of date")
    p = add("siem", cmd_siem, "Start or remove the Elasticsearch container")
    p.add_argument("action", choices=["up", "down"])
    args = parser.parse_args()
    sys.exit(args.func(args))
