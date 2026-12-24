"""The proof file: what a rule must match, what it is known to miss, and how noisy it may be."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path

import yaml

from .data import ROOT, is_holdout, manifest
from .engine import CompiledRule, load_rule

DETECTIONS = ROOT / "detections"


@dataclass
class Recording:
    path: str
    match: list[int] = field(default_factory=list)
    """Record IDs of malicious events the rule must match, exactly."""
    miss: dict[int, str] = field(default_factory=dict)
    """Record IDs of malicious events the rule does not match, with the reason."""


@dataclass
class Ignored:
    """Events that were read and do not count as the attack, with one reason for the group."""

    reason: str
    records: dict[str, list[int]]
    fires: bool = False
    """The rule does match these events, and that is correct, but they are not part of the attack."""


@dataclass
class Detection:
    slug: str

    @property
    def folder(self) -> Path:
        return DETECTIONS / self.slug

    @cached_property
    def proof(self) -> dict:
        return yaml.safe_load((self.folder / "proof.yml").read_text(encoding="utf-8"))

    @cached_property
    def sigma(self):
        return load_rule(self.folder / "rule.yml")

    @cached_property
    def rule(self) -> CompiledRule:
        return CompiledRule(self.folder / "rule.yml")

    @cached_property
    def untuned(self) -> CompiledRule:
        return CompiledRule(self.folder / "rule.untuned.yml")

    @cached_property
    def recordings(self) -> dict[str, Recording]:
        out = {}
        for path, entry in self.proof["recordings"].items():
            known = set(entry) - {"match", "miss"}
            if known:
                raise ValueError(f"{self.slug}: unknown keys {known} for {path}")
            out[path] = Recording(path, entry.get("match") or [], entry.get("miss") or {})
        return out

    @cached_property
    def ignored(self) -> list[Ignored]:
        return [Ignored(**group) for group in self.proof.get("ignored", [])]

    def expected(self, path: str) -> set[int]:
        """Every record the rule must match in this recording. Nothing else may match."""
        recording = self.recordings.get(path)
        out = set(recording.match) if recording else set()
        for group in self.ignored:
            if group.fires:
                out |= set(group.records.get(path, []))
        return out

    def labelled(self, path: str) -> list[int]:
        """Every record that has a label. A record that appears twice here has two labels."""
        recording = self.recordings.get(path)
        out = [*recording.match, *recording.miss] if recording else []
        for group in self.ignored:
            out += group.records.get(path, [])
        return out

    def split(self, recording: Recording) -> str:
        """'tune' or 'holdout', decided by file hash (see data.is_holdout).

        If the hash puts every attack recording of a rule in the held-out part, nothing would be
        left to write the rule from. Such a rule has no held-out set, and the pages say so.
        """
        hashes = manifest()
        attacks = [r for r in self.recordings.values() if r.match or r.miss]
        if all(is_holdout(hashes[r.path]) for r in attacks):
            return "tune"
        return "holdout" if is_holdout(hashes[recording.path]) else "tune"

    def limit(self, which: str) -> int:
        return self.proof["false_positive_limit"][which]


def all_detections() -> list[Detection]:
    return [Detection(p.parent.name) for p in sorted(DETECTIONS.glob("*/proof.yml"))]
