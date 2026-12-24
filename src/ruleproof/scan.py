"""Run every rule over the datasets in parallel."""

from __future__ import annotations

import os
import re
import tempfile
from collections import Counter, defaultdict
from collections.abc import Iterable
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path

from . import data, siem
from .evtx_reader import Segment, UnreadableRecord, read_segment, segments
from .proof import all_detections

SUMMARY_FIELDS = (
    "SourceImage", "Image", "CommandLine", "ParentImage", "GrantedAccess", "TargetObject", "Details",
    "PipeName", "ServiceName", "ImagePath", "SubjectUserName", "TargetUserName",
)  # fmt: skip

_rules = None


def _load_rules():
    global _rules
    if _rules is None:
        _rules = [(d.slug, d.rule, d.untuned) for d in all_detections()]
    return _rules


def _anonymous(text: str) -> str:
    """Collapse random parts of paths so that the same program groups into one line."""
    text = re.sub(r"\{[0-9A-Fa-f-]{36}\}", "{guid}", text)
    text = re.sub(r"S-1-5-21-[\d-]+", "<SID>", text)
    return text


def scan_segment(segment: Segment, load: tuple | None = None) -> dict:
    """Evaluate every rule on one segment and, if asked, send the same events to Elasticsearch."""
    loader = siem.Loader(*load) if load else None
    out = {
        "indexed": 0,
        "events": 0,
        "unreadable": 0,
        "scope": Counter(),
        "tuned": defaultdict(list),
        "untuned": defaultdict(list),
        "noise": defaultdict(Counter),
    }
    rules = _load_rules()
    for event in read_segment(segment):
        if isinstance(event, UnreadableRecord):
            out["unreadable"] += 1
            continue
        out["events"] += 1
        if loader:
            loader.add(event)
        for slug, tuned, untuned in rules:
            if not (tuned.in_scope(event) or untuned.in_scope(event)):
                continue
            out["scope"][slug] += 1
            record = int(event["EventRecordID"])
            if tuned.matches(event):
                fields = {k: _anonymous(event[k])[:400] for k in SUMMARY_FIELDS if event.get(k)}
                out["tuned"][slug].append((record, fields))
            if untuned.matches(event):
                out["untuned"][slug].append(record)
                source = event.get("SourceImage") or event.get("Image") or event.get("ServiceName") or ""
                out["noise"][slug][source.rsplit("\\", 1)[-1].lower()] += 1
    if loader:
        loader.flush()
        out["indexed"] = loader.count
    return out


def _merge(parts: Iterable[dict]) -> dict:
    total = {
        "events": 0, "unreadable": 0, "indexed": 0, "scope": Counter(),
        "tuned": defaultdict(list), "untuned": defaultdict(list), "noise": defaultdict(Counter),
    }  # fmt: skip
    for part in parts:
        total["events"] += part["events"]
        total["unreadable"] += part["unreadable"]
        total["indexed"] += part["indexed"]
        total["scope"].update(part["scope"])
        for key in ("tuned", "untuned"):
            for slug, hits in part[key].items():
                total[key][slug].extend(hits)
        for slug, counts in part["noise"].items():
            total["noise"][slug].update(counts)
    return total


def pool() -> ProcessPoolExecutor:
    return ProcessPoolExecutor(max_workers=os.cpu_count() or 2)


def scan_files(files: dict[str, Path], executor: ProcessPoolExecutor, load: bool = False) -> dict[str, dict]:
    jobs = {}
    for name, path in files.items():
        target = ("attack", name, tuple(siem.MAPPINGS), None) if load else None
        jobs[name] = [executor.submit(scan_segment, s, target) for s in segments(path)]
    return {name: _merge(f.result() for f in futures) for name, futures in jobs.items()}


def scan_attack(executor: ProcessPoolExecutor, load: bool = False) -> dict[str, dict]:
    root = data.fetch_attack()
    return scan_files({name: root / name for name in data.manifest()}, executor, load)


def _scan_archive(archive: dict, executor: ProcessPoolExecutor, load: bool) -> dict:
    """Each log is unpacked, scanned and deleted, so the 8 GB of clean logs never sit on disk."""
    path = data.fetch_clean(archive)
    target = ("clean", archive["name"], ("ruleproof",), siem.rule_scope()) if load else None
    parts: list[dict] = []
    pending: list[tuple[Path, list]] = []

    def drain(keep: int) -> None:
        while len(pending) > keep:
            file, futures = pending.pop(0)
            parts.extend(f.result() for f in futures)
            file.unlink()

    with tempfile.TemporaryDirectory(dir=data.cache_dir()) as tmp:
        for _, file in data.stream_archive(path, Path(tmp)):
            pending.append((file, [executor.submit(scan_segment, s, target) for s in segments(file)]))
            drain(keep=40)
        drain(keep=0)
    merged = _merge(parts)
    print(f"  {archive['name']}: {merged['events']:,} events", flush=True)
    return merged


def scan_clean(which: str, executor: ProcessPoolExecutor, load: bool = False) -> dict[str, dict]:
    archives = data.clean_archives(which)
    with ThreadPoolExecutor(max_workers=3) as threads:
        results = list(threads.map(lambda a: _scan_archive(a, executor, load), archives))
    return {a["name"]: r for a, r in zip(archives, results, strict=True)}
