"""Check every rule against its proof file and write the results that the pages are built from."""

from __future__ import annotations

import json
import platform
from importlib.metadata import version
from pathlib import Path

from . import data
from .evtx_reader import read_file
from .proof import Detection, all_detections

RESULTS = data.ROOT / "results" / "results.json"


def ids(hits: list) -> list[int]:
    return sorted(h[0] if isinstance(h, tuple | list) else h for h in hits)


def check_attack(d: Detection, scanned: dict[str, dict]) -> list[str]:
    """The rule must match exactly the listed records, in all recordings, listed or not."""
    problems = []
    for path in d.recordings:
        if path not in scanned:
            problems.append(f"{d.slug}: {path} is not in the pinned dataset")
    for path, result in scanned.items():
        found = ids(result["tuned"].get(d.slug, []))
        recording = d.recordings.get(path)
        expected = sorted(recording.match) if recording else []
        lost = sorted(set(expected) - set(found))
        extra = sorted(set(found) - set(expected))
        if lost:
            problems.append(f"{d.slug}: no longer catches {path} records {lost}")
        if extra:
            problems.append(f"{d.slug}: unexpected match in {path} records {extra}")
    return problems


def check_clean(d: Detection, scanned: dict[str, dict], which: str) -> list[str]:
    if not scanned:
        return []
    count = sum(len(r["tuned"].get(d.slug, [])) for r in scanned.values())
    limit = d.limit(which)
    if count > limit:
        return [f"{d.slug}: {count} false positives on the clean logs, limit is {limit} ({which})"]
    return []


def check_labels(d: Detection, root: Path) -> list[str]:
    """Every record ID in the proof file must exist, and evidence fields must be present."""
    problems = []
    wanted: dict[str, set[int]] = {}
    for path, r in d.recordings.items():
        wanted[path] = {*r.match, *r.miss, *r.benign}
        overlap = set(r.match) & (set(r.miss) | set(r.benign))
        if overlap:
            problems.append(f"{d.slug}: {path} records {sorted(overlap)} are labelled twice")
    for path, records in wanted.items():
        present = {int(e["EventRecordID"]) for e in read_file(root / path)}
        if records - present:
            problems.append(f"{d.slug}: {path} has no records {sorted(records - present)}")
    return problems


def evidence(d: Detection, root: Path) -> list[dict]:
    out = []
    for item in d.proof.get("evidence", []):
        event = next(e for e in read_file(root / item["recording"]) if int(e["EventRecordID"]) == item["record"])
        missing = [f for f in item["fields"] if f not in event]
        if missing:
            raise SystemExit(f"{d.slug}: record {item['record']} has no fields {missing}")
        marks = item.get("highlight", [])
        absent = [m for m in marks if not any(m in event[f] for f in item["fields"])]
        if absent:
            raise SystemExit(f"{d.slug}: record {item['record']} does not contain {absent}")
        out.append(
            {
                "recording": item["recording"],
                "record": item["record"],
                "event_id": int(event["EventID"]),
                "channel": event["Channel"],
                "time": event["TimeCreated"],
                "fields": {f: event[f] for f in item["fields"]},
                "highlight": marks,
                "note": item["note"],
            }
        )
    return out


def attack_summary(d: Detection) -> dict:
    """Count what is caught, separately for tuning and held-out recordings."""
    out = {}
    for split in ("tune", "holdout"):
        attacks = [r for r in d.recordings.values() if (r.match or r.miss) and d.split(r) == split]
        out[split] = {
            "recordings": len(attacks),
            "recordings_caught": sum(bool(r.match) for r in attacks),
            "events": sum(len(r.match) + len(r.miss) for r in attacks),
            "events_caught": sum(len(r.match) for r in attacks),
        }
    return out


def clean_summary(d: Detection, scanned: dict[str, dict]) -> dict:
    hosts = {}
    noise: dict[str, int] = {}
    hits = []
    for host, r in scanned.items():
        hosts[host] = {
            "in_scope": r["scope"].get(d.slug, 0),
            "before": len(r["untuned"].get(d.slug, [])),
            "after": len(r["tuned"].get(d.slug, [])),
        }
        for name, count in r["noise"].get(d.slug, {}).items():
            noise[name] = noise.get(name, 0) + count
        hits += [
            {"host": host, "record": h[0], "fields": h[1]} for h in sorted(r["tuned"].get(d.slug, []), key=lambda h: h[0])
        ]
    top = sorted(noise.items(), key=lambda kv: (-kv[1], kv[0]))[:8]
    return {
        "hosts": hosts,
        **{k: sum(h[k] for h in hosts.values()) for k in ("in_scope", "before", "after")},
        "noise_before": [{"source": n, "count": c} for n, c in top],
        "hits_after": hits[:25],
    }


def build_results(attack: dict[str, dict], clean: dict[str, dict], siem: dict | None) -> dict:
    root = data.attack_dir()
    detections = []
    for d in all_detections():
        level = d.sigma.level.name.lower()
        techniques = [t.name.removeprefix("t").upper() for t in d.sigma.tags if t.name[1:2].isdigit()]
        detections.append(
            {
                "slug": d.slug,
                "title": d.sigma.title,
                "level": level,
                "tactic": d.proof["tactic"],
                "techniques": [f"T{t.lstrip('T')}" for t in techniques],
                "log_source": {"channels": sorted(d.rule.channels), "event_ids": sorted(map(int, d.rule.event_ids))},
                "attack": attack_summary(d),
                "recordings": [
                    {
                        "path": r.path, "split": d.split(r), "sha256": data.manifest()[r.path],
                        "match": sorted(r.match), "miss": {str(k): v for k, v in r.miss.items()},
                        "benign": {str(k): v for k, v in r.benign.items()},
                    }
                    for r in d.recordings.values()
                ],
                "clean": clean_summary(d, clean),
                "false_positive_limit": d.proof["false_positive_limit"],
                "evidence": evidence(d, root),
                "siem": (siem or {}).get("rules", {}).get(d.slug),
            }
        )  # fmt: skip
    return {
        "generated_by": "ruleproof reproduce --clean full",
        "tools": {
            "python": platform.python_version(),
            **{p: version(p) for p in ("evtx", "pysigma", "pysigma-backend-elasticsearch")},
        },
        "attack": {
            "recordings": len(attack), "events": sum(r["events"] for r in attack.values()),
            "unreadable": sum(r["unreadable"] for r in attack.values()),
            "unique_recordings": len(set(data.manifest().values())),
        },
        "clean": {
            "hosts": {h: r["events"] for h, r in clean.items()},
            "events": sum(r["events"] for r in clean.values()),
            "unreadable": sum(r["unreadable"] for r in clean.values()),
        },
        "siem": {k: v for k, v in (siem or {}).items() if k != "rules"} or None,
        "detections": detections,
    }  # fmt: skip


def compare_with_published(results: dict) -> list[str]:
    """Fresh numbers must equal the committed ones, for every clean host that was scanned."""
    if not RESULTS.exists():
        return ["results/results.json is missing"]
    published = {d["slug"]: d for d in json.loads(RESULTS.read_text())["detections"]}
    problems = []
    for d in results["detections"]:
        old = published.get(d["slug"])
        if old is None:
            problems.append(f"{d['slug']}: not in results/results.json")
            continue
        for key in ("title", "level", "attack", "recordings", "evidence"):
            if old[key] != d[key]:
                problems.append(f"{d['slug']}: published '{key}' differs from a fresh run")
        for host, fresh in d["clean"]["hosts"].items():
            if old["clean"]["hosts"].get(host) != fresh:
                problems.append(
                    f"{d['slug']}: published numbers for {host} differ: {old['clean']['hosts'].get(host)} != {fresh}"
                )
    if set(published) - {d["slug"] for d in results["detections"]}:
        problems.append("results/results.json contains a detection that no longer exists")
    return problems


def write_results(results: dict) -> None:
    RESULTS.parent.mkdir(exist_ok=True)
    RESULTS.write_text(json.dumps(results, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
