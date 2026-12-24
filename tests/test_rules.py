"""Checks that need no recordings. The recordings themselves are checked by `ruleproof test`."""

import json
import re
import uuid
from datetime import date

import pytest
from sigma.collection import SigmaCollection
from sigma.plugins import InstalledSigmaPlugins
from sigma.validation import SigmaValidator

from ruleproof import data
from ruleproof.rules import CASES, load_drafts, load_next, load_rules, logic_hash

RULES = load_rules()
each_rule = pytest.mark.parametrize("rule", RULES + load_next(), ids=lambda r: r.slug)
locked_rule = pytest.mark.parametrize("rule", RULES, ids=lambda r: r.slug)


@each_rule
def test_rule_is_complete(rule):
    raw = rule.raw
    uuid.UUID(raw["id"])
    date.fromisoformat(str(raw["date"]))
    assert raw["level"] in {"medium", "high", "critical"}
    assert raw["falsepositives"] and raw["description"] and raw["references"]


@each_rule
def test_attack_tags_match_the_current_mitre_data(rule):
    known = json.loads((data.ROOT / "data" / "attack.json").read_text())["techniques"]
    tactics = {t for technique in rule.techniques for t in known[technique]["tactics"]}
    assert rule.techniques
    # Remote execution over admin shares is lateral movement; running scripts is execution.
    assert set(rule.tactics) <= tactics | {"execution"}


@each_rule
def test_sigma_validators_find_nothing(rule):
    # The attacktag validator downloads MITRE data, so it runs in CI through `sigma check`.
    validators = {k: v for k, v in InstalledSigmaPlugins.autodiscover().validators.items() if k != "attacktag"}
    issues = SigmaValidator(validators.values()).validate_rules(
        iter(SigmaCollection.from_yaml(rule.path.read_text()).rules)
    )
    assert [str(i) for i in issues] == []


@locked_rule
def test_logic_is_unchanged_since_the_freeze(rule):
    frozen = json.loads((data.ROOT / "data" / "frozen.json").read_text())["rules"]
    assert logic_hash(rule) == frozen[rule.slug], "changing a rule means the unseen results no longer describe it"


@each_rule
def test_case_explains_the_rule(rule):
    case = rule.case
    assert len(case["triage"]) >= 3 and case["evade"] and case["lesson"]
    shown = next(d for d in case["development"] if d["recording"] == case["example"]["recording"])
    assert case["example"]["record"] in shown["records"]
    held = case["heldout"]
    assert held["caught"] or held["none_because"], "say why there is no unseen attack to test on"


def test_every_rule_has_a_draft_and_a_case():
    slugs = {r.slug for r in RULES}
    assert slugs == set(load_drafts()) == {p.stem for p in CASES.glob("*.yml")}
    assert len({r.raw["id"] for r in RULES}) == len(RULES)


def test_sources_are_pinned():
    src = data.sources()
    assert all(re.fullmatch(r"[0-9a-f]{40}", src[k]["commit"]) for k in ("development", "holdout"))
    assert all(re.fullmatch(r"[0-9a-f]{64}", h) for s in ("tuning", "unseen") for h in src["clean"][s].values())
