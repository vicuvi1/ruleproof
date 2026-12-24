"""Evaluate Sigma rules directly against events, without a SIEM.

pySigma parses the rule and applies the same public pipelines used for conversion
(``process_creation`` becomes Sysmon event 1, and so on). This module then walks the parsed
condition tree. Anything it does not support raises: a rule must never pass because a
condition was skipped.

The Elasticsearch check runs the converted query for the same rule on the same events, so this
evaluator is itself tested by a second, independent implementation.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

from sigma.conditions import ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT, ConditionOR
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.pipelines.windows import windows_logsource_pipeline
from sigma.rule import SigmaRule
from sigma.types import SigmaExists, SigmaNull, SigmaNumber, SigmaRegularExpression, SigmaString, SpecialChars

Event = dict[str, str]
Predicate = Callable[[Event], bool]


class UnsupportedCondition(Exception):
    pass


def load_rule(path: str | Path) -> SigmaRule:
    return SigmaRule.from_yaml(Path(path).read_text(encoding="utf-8"))


def _string_regex(value: SigmaString) -> re.Pattern[str]:
    out = []
    for part in value.s:
        if isinstance(part, str):
            out.append(re.escape(part))
        elif part == SpecialChars.WILDCARD_MULTI:
            out.append(".*")
        elif part == SpecialChars.WILDCARD_SINGLE:
            out.append(".")
        else:
            raise UnsupportedCondition(f"placeholder {part!r} in {value}")
    return re.compile("".join(out), re.IGNORECASE | re.DOTALL)


def _match_value(field: str, value) -> Predicate:
    if isinstance(value, SigmaNull):
        return lambda e: field not in e
    if isinstance(value, SigmaExists):
        return lambda e: (field in e) == value.exists
    if isinstance(value, SigmaNumber):
        text = str(value.number)
        return lambda e: e.get(field) == text
    if isinstance(value, SigmaRegularExpression):
        if value.flags:
            raise UnsupportedCondition("regular expression flags")
        pattern = re.compile(str(value.regexp))
        return lambda e: field in e and pattern.search(e[field]) is not None
    if isinstance(value, SigmaString):
        if not value.contains_special():
            text = str(value.to_plain()).lower()
            return lambda e: field in e and e[field].lower() == text
        pattern = _string_regex(value)
        return lambda e: field in e and pattern.fullmatch(e[field]) is not None
    raise UnsupportedCondition(f"{type(value).__name__} on field {field}")


def _compile(node) -> Predicate:
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return _match_value(node.field, node.value)
    if isinstance(node, ConditionAND):
        parts = [_compile(a) for a in node.args]
        return lambda e: all(p(e) for p in parts)
    if isinstance(node, ConditionOR):
        parts = [_compile(a) for a in node.args]
        return lambda e: any(p(e) for p in parts)
    if isinstance(node, ConditionNOT):
        part = _compile(node.args[0])
        return lambda e: not part(e)
    raise UnsupportedCondition(type(node).__name__)


def _scope(node) -> tuple[set[str], set[str]]:
    """Channels and event IDs the rule can match, taken from its top-level AND."""
    channels: set[str] = set()
    ids: set[str] = set()

    def equals(item) -> tuple[str, set[str]] | None:
        if isinstance(item, ConditionFieldEqualsValueExpression):
            return item.field, {str(item.value)}
        if isinstance(item, ConditionOR):
            found = [equals(a) for a in item.args]
            if all(found) and len({f[0] for f in found}) == 1:
                return found[0][0], set().union(*(f[1] for f in found))
        return None

    def walk(item) -> None:
        if isinstance(item, ConditionAND):
            for arg in item.args:
                walk(arg)
            return
        hit = equals(item)
        if hit and hit[0] == "Channel":
            channels.update(hit[1])
        elif hit and hit[0] == "EventID":
            ids.update(hit[1])

    walk(node)
    return channels, ids


class CompiledRule:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        rule = load_rule(path)
        pipeline = sysmon_pipeline() + windows_logsource_pipeline()
        pipeline.apply(rule)
        trees = [c.parsed for c in rule.detection.parsed_condition]
        if len(trees) != 1:
            raise UnsupportedCondition(f"{path}: expected exactly one condition")
        self.title = rule.title
        self.predicate = _compile(trees[0])
        self.channels, self.event_ids = _scope(trees[0])
        if not self.channels or not self.event_ids:
            raise UnsupportedCondition(f"{path}: a rule must pin its channel and event IDs")

    def in_scope(self, event: Event) -> bool:
        """The event is of the type this rule inspects. This is the denominator for false positives."""
        return event["EventID"] in self.event_ids and event["Channel"] in self.channels

    def matches(self, event: Event) -> bool:
        return self.in_scope(event) and self.predicate(event)
