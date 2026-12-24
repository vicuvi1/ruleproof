"""Convert the Sigma rules to Elasticsearch, Splunk and Microsoft Sentinel queries.

Only the Elasticsearch queries are executed by this project. The Splunk and Sentinel files say so
in their first line.
"""

from __future__ import annotations

from pathlib import Path

from sigma.backends.elasticsearch import LuceneBackend
from sigma.backends.kusto import KustoBackend
from sigma.backends.splunk import SplunkBackend
from sigma.pipelines.elasticsearch.windows import ecs_windows
from sigma.pipelines.splunk import splunk_windows_pipeline
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.processing.conditions import IncludeFieldCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import DropDetectionItemTransformation, FieldMappingTransformation

from .data import ROOT
from .engine import CompiledRule, load_rule

OUTPUT = ROOT / "converted"
NOT_EXECUTED = "Converted from Sigma, not executed. No Splunk or Sentinel instance has run this query."


def _single(queries: list[str], path: Path) -> str:
    if len(queries) != 1:
        raise ValueError(f"{path}: expected one query, got {len(queries)}")
    return queries[0]


def winlogbeat_fields() -> ProcessingPipeline:
    """Correct one field that the public ECS pipeline leaves behind.

    Winlogbeat's Sysmon module moves the registry value from ``winlog.event_data.Details`` to
    ``registry.data.strings`` and removes the original. A query on the old name finds nothing and
    gives no error. The Elasticsearch check of this project found that.
    """
    mapping = {"winlog.event_data.Details": "registry.data.strings"}
    return ProcessingPipeline(items=[ProcessingItem(FieldMappingTransformation(mapping))])


def lucene_query(path: str | Path) -> str:
    pipeline = sysmon_pipeline() + ecs_windows() + winlogbeat_fields()
    return _single(LuceneBackend(pipeline).convert_rule(load_rule(path)), path)


def splunk_query(path: str | Path) -> str:
    return _single(SplunkBackend(sysmon_pipeline() + splunk_windows_pipeline()).convert_rule(load_rule(path)), path)


def _fields(detection_items, found: list[str]) -> list[str]:
    for item in detection_items:
        if hasattr(item, "detection_items"):
            _fields(item.detection_items, found)
        elif item.field and item.field not in found:
            found.append(item.field)
    return found


def sentinel_query(path: str | Path) -> str:
    """KQL for the tables Sentinel really uses.

    Security events have their own columns in ``SecurityEvent``. Sysmon and System events arrive in
    ``Event`` with their fields inside an XML string, so each field the rule needs is extracted first.
    Channel and event ID are written here as integers; the converter would compare them as text.
    """
    compiled = CompiledRule(path)
    rule = load_rule(path)
    channel = next(iter(compiled.channels))
    event_ids = ", ".join(sorted(compiled.event_ids, key=int))
    already_filtered = ("EventID", "Channel", "Provider_Name")
    drop = ProcessingPipeline(
        items=[
            ProcessingItem(
                DropDetectionItemTransformation(),
                field_name_conditions=[IncludeFieldCondition(fields=list(already_filtered))],
            )
        ]
    )
    fields: list[str] = []
    for detection in rule.detection.detections.values():
        _fields(detection.detection_items, fields)
    fields = [f for f in fields if f not in already_filtered]
    if channel == "Security":
        lines = ["SecurityEvent", f"| where EventID in ({event_ids})"]
    else:
        lines = ["Event", f'| where EventLog == "{channel}" and EventID in ({event_ids})']
        lines += [f"| extend {f} = extract(@'<Data Name=\"{f}\">([^<]*)</Data>', 1, EventData)" for f in fields]
    if fields:
        condition = _single(KustoBackend(drop).convert_rule(rule), path)
        lines.append(f"| where {condition}")
    return "\n".join(lines)


def render_all() -> dict[Path, str]:
    """{file: content} for every converted query."""
    from .proof import all_detections

    files = {}
    for d in all_detections():
        path = d.folder / "rule.yml"
        head = f"{d.sigma.title} (detections/{d.slug}/rule.yml)"
        files[OUTPUT / "elasticsearch" / f"{d.slug}.lucene"] = lucene_query(path) + "\n"
        files[OUTPUT / "splunk" / f"{d.slug}.spl"] = f"```{NOT_EXECUTED}```\n```{head}```\n{splunk_query(path)}\n"
        files[OUTPUT / "sentinel" / f"{d.slug}.kql"] = f"// {NOT_EXECUTED}\n// {head}\n{sentinel_query(path)}\n"
    return files
