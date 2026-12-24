"""Read EVTX files into flat dictionaries that Sigma field names can be matched against.

An EVTX file is a 4 KiB header followed by independent 64 KiB chunks. Large files are therefore
split into chunk ranges ("segments") so that several processes can parse one file at once.
"""

from __future__ import annotations

import io
import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import orjson
from evtx import PyEvtxParser

HEADER = 4096
CHUNK = 65536
CHUNKS_PER_SEGMENT = 400  # about 25 MB


@dataclass(frozen=True)
class Segment:
    path: str
    start: int
    count: int


class UnreadableRecord(Exception):
    """A record the parser could not decode. Counted and reported, never silently skipped."""


def segments(path: str | Path) -> list[Segment]:
    size = os.path.getsize(path)
    total = max(1, -(-(size - HEADER) // CHUNK))
    return [Segment(str(path), i, min(CHUNKS_PER_SEGMENT, total - i)) for i in range(0, total, CHUNKS_PER_SEGMENT)]


def _text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        return "\n".join(_text(v) for v in value)
    return str(value)


def _collect(node: dict, out: dict[str, str]) -> None:
    for key, value in node.items():
        if key == "#attributes":
            continue
        if isinstance(value, dict):
            if "#text" in value:
                out.setdefault(key, _text(value["#text"]))
            else:
                _collect(value, out)
        else:
            out.setdefault(key, _text(value))


def flatten(raw: dict) -> dict[str, str]:
    """Turn one parsed event into {field: string}.

    ``EventRecordID`` is the number Event Viewer shows (System/EventRecordID), not the position
    of the record inside an exported file. The two differ in most of the public recordings.
    """
    event = raw["Event"]
    system = event["System"]
    event_id = system["EventID"]
    if isinstance(event_id, dict):
        event_id = event_id["#text"]
    data: dict[str, str] = {}
    for part in ("EventData", "UserData"):
        if isinstance(event.get(part), dict):
            _collect(event[part], data)
    data.update(
        EventID=str(event_id),
        Channel=_text(system.get("Channel")),
        Provider_Name=_text(system["Provider"]["#attributes"].get("Name")),
        Computer=_text(system.get("Computer")),
        EventRecordID=str(system.get("EventRecordID")),
        TimeCreated=_text(system["TimeCreated"]["#attributes"].get("SystemTime")),
    )
    return data


def read_segment(segment: Segment) -> Iterator[dict[str, str] | UnreadableRecord]:
    with open(segment.path, "rb") as handle:
        header = handle.read(HEADER)
        handle.seek(HEADER + segment.start * CHUNK)
        blob = header + handle.read(segment.count * CHUNK)
    records = iter(PyEvtxParser(io.BytesIO(blob)).records_json())
    while True:
        try:
            record = next(records)
        except StopIteration:
            return
        except RuntimeError as error:  # a damaged record, for example at the end of a truncated log
            yield UnreadableRecord(str(error))
            continue
        if not isinstance(record, dict):
            yield UnreadableRecord(str(record))
            continue
        yield flatten(orjson.loads(record["data"]))


def read_file(path: str | Path) -> Iterator[dict[str, str] | UnreadableRecord]:
    for segment in segments(path):
        yield from read_segment(segment)
