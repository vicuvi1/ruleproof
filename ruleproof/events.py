"""Read Windows events from EVTX files and OTRF JSON recordings into one flat shape.

The flat shape is a dict: Channel, EventID, Computer, RecordID, Time, plus every EventData field
under its original Windows name. Sigma rules, SQLite and Elasticsearch all see the same names.
"""

from __future__ import annotations

import json
import zipfile
from collections.abc import Iterator
from pathlib import Path

from evtx import PyEvtxParser


def _text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, dict):
        return str(value["#text"]) if "#text" in value else json.dumps(value, sort_keys=True)
    if isinstance(value, list):
        return "\n".join(_text(v) for v in value)
    return str(value)


def flatten(event: dict) -> dict:
    system = event["System"]
    provider = system.get("Provider", {}).get("#attributes", {}).get("Name", "")
    created = system.get("TimeCreated", {}).get("#attributes", {}).get("SystemTime", "")
    flat = {
        "Channel": _text(system.get("Channel")),
        "EventID": int(_text(system["EventID"])),
        "Provider_Name": provider,
        "Computer": _text(system.get("Computer")),
        "RecordID": int(system.get("EventRecordID") or 0),
        "Time": created,
    }
    for section in ("EventData", "UserData"):
        body = event.get(section)
        if not isinstance(body, dict):
            continue
        for key, value in body.items():
            if key == "#attributes":
                continue
            if section == "UserData" and isinstance(value, dict):
                for inner, inner_value in value.items():
                    if inner != "#attributes":
                        # Event 104 names the cleared log "Channel", which clashes with the real channel.
                        flat[f"UserData_{inner}" if inner in flat else inner] = _text(inner_value)
            else:
                flat.setdefault(key, _text(value))
    return flat


def _wanted(raw: dict, keep: set[tuple[str, int]] | None) -> bool:
    if keep is None:
        return True
    system = raw["System"]
    return (_text(system.get("Channel")), int(_text(system["EventID"]))) in keep


def read_evtx(path: Path, keep: set[tuple[str, int]] | None = None, stats: dict | None = None) -> Iterator[dict]:
    """Yield flat events. `stats` counts every record, including those `keep` filters out."""
    stats = stats if stats is not None else {}
    for record in PyEvtxParser(str(path), number_of_threads=1).records_json():
        stats["events"] = stats.get("events", 0) + 1
        event = json.loads(record["data"])["Event"]
        if _wanted(event, keep):
            yield flatten(event)


# Bookkeeping added by the OTRF log shipper, not by Windows.
_OTRF_NOISE = {"@timestamp", "@version", "tags", "port", "host", "SourceModuleName", "SourceModuleType", "Message"}


def read_otrf(path: Path, stats: dict | None = None) -> Iterator[dict]:
    """Yield flat events from an OTRF zip (one JSON object per line)."""
    stats = stats if stats is not None else {}
    with zipfile.ZipFile(path) as archive:
        for name in sorted(archive.namelist()):
            if not name.endswith(".json"):
                continue
            with archive.open(name) as fh:
                for line in fh:
                    if not line.strip():
                        continue
                    raw = json.loads(line)
                    stats["events"] = stats.get("events", 0) + 1
                    flat = {k: _text(v) for k, v in raw.items() if k not in _OTRF_NOISE}
                    flat["EventID"] = int(raw["EventID"])
                    flat["Computer"] = _text(raw.get("Hostname") or raw.get("Computer"))
                    flat["RecordID"] = int(raw.get("RecordNumber") or 0)
                    flat["Time"] = _text(raw.get("EventTime") or raw.get("@timestamp"))
                    yield flat
