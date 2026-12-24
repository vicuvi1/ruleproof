"""The lab scripts have never run on Windows. These tests only check that their parts fit together."""

import json
import xml.etree.ElementTree as ET

import pytest

from ruleproof import cli, data, engine
from ruleproof.rules import load_next, load_rules, required_events

LAB = data.ROOT / "lab"
TESTS = json.loads((LAB / "atomic-tests.json").read_text())["tests"]
RULES = {r.slug: r for r in load_rules() + load_next()}
NO_LAB_TEST = {"dcsync", "psexec-named-pipe", "impacket-remote-exec", "server-process-spawns-shell"}


@pytest.mark.parametrize("test", TESTS, ids=lambda t: t["rule"])
def test_the_event_we_expect_would_raise_the_alert(test):
    event = {"Computer": "LAB", "RecordID": 1, "Time": "2026-01-01T00:00:00Z"} | test["expected_event"]
    assert engine.run([event], [RULES[test["rule"]]])[test["rule"]]
    assert (event["Channel"], event["EventID"]) in required_events([RULES[test["rule"]]])


def test_every_rule_has_a_lab_test_or_a_reason():
    without = set(RULES) - {t["rule"] for t in TESTS}
    assert without == NO_LAB_TEST | {"lsass-memory-access", "user-environment-hijack"}
    readme = (LAB / "README.md").read_text()
    assert all(f"`{slug}`" in readme for slug in without | {t["rule"] for t in TESTS})


def test_sysmon_configuration_is_well_formed():
    root = ET.parse(LAB / "sysmon.xml").getroot()  # noqa: S314 - our own file
    kinds = {group[0].tag for group in root.iter("RuleGroup")}
    assert kinds == {"ProcessCreate", "ProcessAccess", "RegistryEvent", "PipeEvent", "WmiEvent"}


def test_an_empty_lab_folder_is_not_a_pass(tmp_path, monkeypatch):
    monkeypatch.setattr("sys.argv", ["ruleproof", "lab", str(tmp_path)])
    with pytest.raises(SystemExit, match="no .evtx files"):
        cli.main()
