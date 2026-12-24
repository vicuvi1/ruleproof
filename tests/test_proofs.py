"""Checks on the proof files that need no downloads."""

import re

import pytest

from ruleproof.data import is_holdout, manifest
from ruleproof.proof import all_detections

DETECTIONS = all_detections()


@pytest.fixture(params=DETECTIONS, ids=lambda d: d.slug)
def detection(request):
    return request.param


def test_there_are_detections():
    assert DETECTIONS


def test_recordings_exist_in_the_pinned_dataset(detection):
    assert set(detection.recordings) <= set(manifest())


def test_every_rule_catches_at_least_one_real_attack(detection):
    assert any(r.match for r in detection.recordings.values())


def test_every_miss_has_a_reason(detection):
    for r in detection.recordings.values():
        for reason in r.miss.values():
            assert len(reason) > 15
    for group in detection.ignored:
        assert len(group.reason) > 15 and group.records


def test_every_record_has_one_label(detection):
    for path in manifest():
        labelled = detection.labelled(path)
        assert len(labelled) == len(set(labelled))


def test_held_out_set_follows_the_file_hash(detection):
    attacks = [r for r in detection.recordings.values() if r.match or r.miss]
    if any(not is_holdout(manifest()[r.path]) for r in attacks):
        for r in attacks:
            assert detection.split(r) == ("holdout" if is_holdout(manifest()[r.path]) else "tune")
    else:
        assert {detection.split(r) for r in attacks} == {"tune"}


def test_rule_metadata(detection):
    rule = detection.sigma
    assert rule.id and rule.description and rule.level and rule.falsepositives and rule.references
    assert any(re.fullmatch(r"t\d{4}(\.\d{3})?", t.name) for t in rule.tags)
    assert detection.untuned.event_ids and detection.untuned.path != detection.rule.path


def test_limits(detection):
    assert 0 <= detection.limit("subset") <= detection.limit("full")
