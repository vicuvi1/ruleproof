"""Score the rules on each kind of data and return plain dicts for results/*.json."""

from __future__ import annotations

from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from functools import cache, partial

from . import data, engine, events
from .rules import DRAFTS, NEXT, Rule, load_drafts, load_next, load_rules, required_events


@cache
def _rules(second: bool = False) -> tuple[list[Rule], list[Rule]]:
    """The rules and their drafts, for the frozen test or for round two."""
    drafts = list(load_drafts(NEXT / "drafts" if second else DRAFTS).values())
    for draft in drafts:
        draft.slug = f"draft:{draft.slug}"
    return load_next() if second else load_rules(), drafts


@cache
def _keep(second: bool = False) -> set[tuple[str, int]]:
    rules, drafts = _rules(second)
    return required_events(rules + drafts)


def _hits(rows, rules) -> dict[str, list[dict]]:
    return {slug: found for slug, found in engine.run(rows, rules).items() if found}


def _development(name: str, second: bool = False) -> tuple[str, dict]:
    rules, drafts = _rules(second)
    found = _hits(events.read_evtx(data.recording(name), _keep(second)), rules + drafts)
    return name, {slug: sorted(e["RecordID"] for e in rows) for slug, rows in found.items()}


def _example(rule: Rule, second: bool) -> dict:
    """The event shown on the rule's page, copied from the recording and never typed by hand."""
    want = rule.case["example"]
    for event in events.read_evtx(data.recording(want["recording"]), _keep(second)):
        if event["RecordID"] == want["record"]:
            return {
                f: event[f]
                for f in ("Channel", "EventID", "Computer", "RecordID", "Time", *want["fields"])
                if f in event
            }
    raise SystemExit(f"{rule.slug}: record {want['record']} is not in {want['recording']}")


def development(second: bool = False) -> dict:
    """Compare every match in every development recording with cases/*.yml."""
    actual: dict[str, dict[str, list[int]]] = defaultdict(dict)
    names = data.recordings()
    with ProcessPoolExecutor() as pool:
        for name, found in pool.map(partial(_development, second=second), names, chunksize=4):
            for slug, records in found.items():
                actual[slug][name] = records
    out = {"recordings": len(names), "rules": {}, "problems": [], "examples": {}}
    for rule in _rules(second)[0]:
        expected = {item["recording"]: sorted(item["records"]) for item in rule.case["development"]}
        got = actual[rule.slug]
        for name in sorted(expected.keys() | got.keys()):
            missing = set(expected.get(name, [])) - set(got.get(name, []))
            extra = set(got.get(name, [])) - set(expected.get(name, []))
            if missing:
                out["problems"].append(f"{rule.slug}: missed {sorted(missing)} in {name}")
            if extra:
                out["problems"].append(f"{rule.slug}: unexpected {sorted(extra)} in {name}")
        out["examples"][rule.slug] = _example(rule, second)
        draft = actual[f"draft:{rule.slug}"]
        out["rules"][rule.slug] = {
            "recordings": len(got),
            "events": sum(map(len, got.values())),
            "draft_missed_recordings": sorted(set(got) - set(draft)),
        }
    return out


def _holdout(name: str, second: bool = False) -> tuple[str, int, dict]:
    stats: dict = {}
    found = _hits(events.read_otrf(data.holdout_recording(name), stats), _rules(second)[0])
    return name, stats["events"], {slug: len(rows) for slug, rows in found.items()}


def holdout() -> dict:
    """Score the frozen rules on another lab's attacks, using that lab's own ATT&CK labels as the exam."""
    rules = _rules()[0]
    names, total, actual = data.holdout_recordings(), 0, {}
    with ProcessPoolExecutor() as pool:
        for name, count, found in pool.map(_holdout, names, chunksize=2):
            total += count
            actual[name] = found
    claimed = {t for rule in rules for t in rule.techniques}
    reviewed = {(name, rule.slug) for rule in rules for name in rule.case["heldout"]["caught"]}
    missed = {item["recording"] for rule in rules for item in rule.case["heldout"]["missed"]}
    problems = [f"{slug}: no longer caught in {name}" for name, slug in sorted(reviewed) if slug not in actual[name]]
    exam, labels = [], data.holdout_labels()
    for name, label in sorted(labels.items()):
        if techniques := sorted(label["techniques"] & claimed):
            by = sorted(slug for slug in actual[name] if (name, slug) in reviewed)
            exam.append({"recording": name, "title": label["title"], "techniques": techniques, "caught_by": by})
    other = defaultdict(lambda: {"recordings": 0, "events": 0})
    for name, found in actual.items():
        for slug, count in found.items():
            if (name, slug) not in reviewed:
                other[slug]["recordings"] += 1
                other[slug]["events"] += count
    return {
        "recordings": len(names),
        "events": total,
        "exam": exam,
        "other_matches": dict(other),
        "problems": problems,
        "titles": {n: labels[n]["title"] for n in sorted({r[0] for r in reviewed} | missed) if n in labels},
    }


def second_round() -> dict:
    """Score the round two rules. The second lab was not used to write them; the clean machines were."""
    out, actual = development(second=True), defaultdict(dict)
    with ProcessPoolExecutor() as pool:
        for name, _, found in pool.map(partial(_holdout, second=True), data.holdout_recordings(), chunksize=2):
            for slug, count in found.items():
                actual[slug][name] = count
    labels = data.holdout_labels()
    for rule in _rules(second=True)[0]:
        held = rule.case["heldout"]
        for name in held["caught"]:
            if name not in actual[rule.slug]:
                out["problems"].append(f"{rule.slug}: no longer caught in {name}")
        for item in held["missed"]:
            if item["recording"] in actual[rule.slug]:
                out["problems"].append(f"{rule.slug}: listed as missed, but caught in {item['recording']}")
        out["rules"][rule.slug]["other_matches"] = {
            name: count for name, count in sorted(actual[rule.slug].items()) if name not in held["caught"]
        }
        for name in [*held["caught"], *(item["recording"] for item in held["missed"])]:
            if name in labels:
                out.setdefault("titles", {})[name] = labels[name]["title"]
    return out


_ACTOR = ("SourceImage", "ParentImage", "Image", "SubjectUserName", "ServiceName")


def _actor(event: dict) -> str:
    return next((event[f] for f in _ACTOR if event.get(f)), "unknown")


def _clean(job: tuple[str, str], second: bool = False) -> tuple[str, dict, Counter, dict]:
    baseline, path = job
    rules, drafts = _rules(second)
    stats: dict = {}
    seen: Counter = Counter()

    def counted():
        for event in events.read_evtx(path, _keep(second), stats):
            seen[f"{event['Channel']}|{event['EventID']}"] += 1
            yield event

    found = _hits(counted(), rules + drafts)
    return baseline, stats, seen, {slug: Counter(_actor(e) for e in rows) for slug, rows in found.items()}


def clean(names: list[str], second: bool = False) -> dict:
    """Count alerts on normal machines, and how many events each rule had a chance to alert on."""
    jobs = [(name, p) for name in names for p in data.baseline_files(name)]
    jobs.sort(key=lambda job: -job[1].stat().st_size)  # longest first keeps the workers busy
    machines: dict[str, Counter] = defaultdict(Counter)
    seen: dict[str, Counter] = defaultdict(Counter)
    actors: dict[tuple[str, str], Counter] = defaultdict(Counter)
    with ProcessPoolExecutor() as pool:
        for name, stats, types, found in pool.map(partial(_clean, second=second), jobs):
            machines[name].update(stats)
            seen[name].update(types)
            for slug, who in found.items():
                actors[slug, name].update(who)
    out = {"machines": {}, "rules": {}}
    for name in names:
        out["machines"][name] = {"split": data.split_of(name), **machines[name]}
    for rule in _rules(second)[0]:
        needs = {f"{c}|{i}" for c, i in required_events([rule])}
        out["rules"][rule.slug] = {
            name: {
                "eligible": sum(n for key, n in seen[name].items() if key in needs),
                "alerts": actors[rule.slug, name].total(),
                "draft_alerts": actors[f"draft:{rule.slug}", name].total(),
                "sources": dict(actors[rule.slug, name].most_common()),
            }
            for name in out["machines"]
        }
    return out
