"""Load Sigma rules and convert them for each target."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.pipelines.windows import windows_logsource_pipeline
from sigma.processing.pipeline import ProcessingPipeline

from .data import ROOT

RULES, DRAFTS, NEXT, CASES = ROOT / "rules", ROOT / "rules" / "drafts", ROOT / "rules" / "next", ROOT / "cases"


def windows_pipeline() -> ProcessingPipeline:
    return sysmon_pipeline() + windows_logsource_pipeline()


@dataclass
class Rule:
    slug: str
    path: Path
    raw: dict
    sql: list[str]
    case: dict = field(default_factory=dict)

    @property
    def title(self) -> str:
        return self.raw["title"]

    @property
    def techniques(self) -> list[str]:
        return [t[7:].upper() for t in self.raw["tags"] if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]

    @property
    def tactics(self) -> list[str]:
        return [t[7:] for t in self.raw["tags"] if t.startswith("attack.") and not re.match(r"attack\.t\d", t)]

    def collection(self) -> SigmaCollection:
        return SigmaCollection.from_yaml(self.path.read_text())


def _load(path: Path) -> Rule:
    text = path.read_text()
    sql = sqliteBackend(windows_pipeline()).convert(SigmaCollection.from_yaml(text))
    return Rule(path.stem, path, yaml.safe_load(text), sql)


def load_rules(folder: Path = RULES, cases: Path = CASES) -> list[Rule]:
    rules = [_load(p) for p in sorted(folder.glob("*.yml"))]
    for rule in rules:
        rule.case = yaml.safe_load((cases / f"{rule.slug}.yml").read_text())
    return rules


def load_drafts(folder: Path = DRAFTS) -> dict[str, Rule]:
    return {p.stem: _load(p) for p in sorted(folder.glob("*.yml"))}


def load_next() -> list[Rule]:
    """Round two: rules written after the frozen test. They are scored separately and never mixed in."""
    return load_rules(NEXT, CASES / "next")


def required_events(rules: list[Rule]) -> set[tuple[str, int]]:
    """(channel, event id) pairs the rules can match, read back from the converted SQL."""
    pairs = set()
    for rule in rules:
        for query in rule.sql:
            channels = re.findall(r"\bChannel='([^']+)'", query)
            ids = re.findall(r"\bEventID=(\d+)", query)
            if not channels or not ids:
                raise ValueError(f"{rule.slug}: a query must pin a channel and event IDs: {query}")
            pairs |= {(c, int(i)) for c in channels for i in ids}
    return pairs


def referenced_fields(rules: list[Rule]) -> set[str]:
    return {f for r in rules for q in r.sql for f in re.findall(r"\b([A-Za-z_]\w*)(?= ?(?:=| LIKE | IS ))", q)}


def logic_hash(rule: Rule) -> str:
    """Hash only what decides whether a rule matches, so text and tags can still be corrected."""
    logic = json.dumps([rule.raw["logsource"], rule.raw["detection"]], sort_keys=True)
    return hashlib.sha256(logic.encode()).hexdigest()
