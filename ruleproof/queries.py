"""Convert every rule to the query languages of real SIEMs."""

from __future__ import annotations

from sigma.backends.splunk import SplunkBackend
from sigma.pipelines.splunk import splunk_windows_pipeline
from sigma.pipelines.sysmon import sysmon_pipeline

from .data import ROOT
from .rules import load_next, load_rules
from .siem import lucene

QUERIES = ROOT / "queries"


def convert() -> dict[str, str]:
    """Return {relative path: content} for the Elasticsearch and Splunk versions of each rule."""
    out = {}
    for rule in load_rules() + load_next():
        out[f"elasticsearch/{rule.slug}.lucene"] = "\n".join(lucene(rule)) + "\n"
        splunk = SplunkBackend(sysmon_pipeline() + splunk_windows_pipeline()).convert(rule.collection())
        out[f"splunk/{rule.slug}.spl"] = "\n".join(splunk) + "\n"
    return out


def write() -> int:
    files = convert()
    for name, content in files.items():
        path = QUERIES / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    return len(files)
