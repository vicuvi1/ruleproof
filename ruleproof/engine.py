"""Run converted rules against events in SQLite."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable

from .rules import Rule, referenced_fields


def _name(column: str) -> str:
    return '"' + column.replace('"', '""') + '"'


def build(events: Iterable[dict], fields: set[str]) -> sqlite3.Connection:
    """Load events into an in-memory table. Text columns ignore case, as Sigma matching does."""
    rows = list(events)
    columns, seen = [], set()
    for column in [*sorted(fields), *(c for row in rows for c in row)]:
        if column.lower() not in seen:
            seen.add(column.lower())
            columns.append(column)
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    kinds = {"EventID": "INTEGER", "RecordID": "INTEGER"}
    spec = ", ".join(f"{_name(c)} {kinds.get(c, 'TEXT COLLATE NOCASE')}" for c in columns)
    db.execute(f"CREATE TABLE logs ({spec})")
    marks = ", ".join("?" * len(columns))
    db.executemany(f"INSERT INTO logs VALUES ({marks})", ([r.get(c) for c in columns] for r in rows))  # noqa: S608
    return db


def match(db: sqlite3.Connection, rule: Rule) -> list[dict]:
    found = {}
    for query in rule.sql:
        for row in db.execute(query):
            event = {k: row[k] for k in row.keys() if row[k] not in (None, "")}  # noqa: SIM118
            found[(event["Computer"], event["Channel"], event["RecordID"], event["Time"])] = event
    return sorted(found.values(), key=lambda e: (e["Time"], e["RecordID"]))


def run(events: Iterable[dict], rules: list[Rule]) -> dict[str, list[dict]]:
    db = build(events, referenced_fields(rules))
    try:
        return {rule.slug: match(db, rule) for rule in rules}
    finally:
        db.close()
