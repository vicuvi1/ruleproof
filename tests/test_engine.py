"""The evaluator must follow Sigma's rules, and refuse what it does not understand."""

import pytest

from ruleproof.engine import CompiledRule, UnsupportedCondition

RULE = """
title: Test
id: 00000000-0000-4000-8000-000000000001
status: test
logsource: {{product: windows, category: process_creation}}
detection:
{detection}
"""
SYSMON = "Microsoft-Windows-Sysmon/Operational"


def compile_rule(tmp_path, detection: str) -> CompiledRule:
    path = tmp_path / "rule.yml"
    path.write_text(RULE.format(detection="\n".join("  " + line for line in detection.strip().splitlines())))
    return CompiledRule(path)


def event(**fields) -> dict[str, str]:
    return {"EventID": "1", "Channel": SYSMON, **fields}


@pytest.mark.parametrize(
    ("condition", "fields", "expected"),
    [
        ("Image|endswith: '\\cmd.exe'", {"Image": r"C:\Windows\CMD.EXE"}, True),  # matching ignores case
        ("Image|endswith: '\\cmd.exe'", {"Image": r"C:\Windows\cmd.exe.bak"}, False),
        ("CommandLine|contains|all: ['a', 'b']", {"CommandLine": "xbxa"}, True),
        ("CommandLine|contains|all: ['a', 'b']", {"CommandLine": "xaxa"}, False),
        ("CommandLine|contains: 'a.c'", {"CommandLine": "abc"}, False),  # a dot is a dot, not a wildcard
        ("CommandLine|re: 'i:https?://'", {"CommandLine": "/i:http://x"}, True),
        ("CommandLine|contains: 'x'", {"CommandLine": "line one\nline x"}, True),
        ("CommandLine: null", {}, True),
        ("CommandLine: null", {"CommandLine": "x"}, False),
    ],
)
def test_values(tmp_path, condition, fields, expected):
    rule = compile_rule(tmp_path, f"s: {{{condition}}}\ncondition: s")
    assert rule.matches(event(**fields)) is expected


def test_not_matches_when_the_field_is_missing(tmp_path):
    rule = compile_rule(tmp_path, "s: {Image: a}\nf: {CommandLine: b}\ncondition: s and not f")
    assert rule.matches(event(Image="a"))
    assert not rule.matches(event(Image="a", CommandLine="B"))


def test_scope_comes_from_the_log_source(tmp_path):
    rule = compile_rule(tmp_path, "s: {Image: a}\ncondition: s")
    assert (rule.channels, rule.event_ids) == ({SYSMON}, {"1"})
    assert not rule.matches(event(Image="a") | {"EventID": "5"})
    assert not rule.matches(event(Image="a") | {"Channel": "Security"})


def test_unsupported_conditions_raise(tmp_path):
    with pytest.raises(UnsupportedCondition):
        compile_rule(tmp_path, "s: {ParentProcessId|gt: 5}\ncondition: s")
