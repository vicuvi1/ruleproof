"""Run the converted queries in a real Elasticsearch and compare them with the local engine."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from itertools import islice

from sigma.backends.elasticsearch import LuceneBackend
from sigma.pipelines.elasticsearch.windows import ecs_windows
from sigma.pipelines.sysmon import sysmon_pipeline

from . import data, engine, events
from .ecs import to_document
from .rules import Rule, load_next, load_rules, required_events

INDEX = "ruleproof"
CLEAN = "win7-x86"  # the smallest clean machine; the rules must stay equally quiet in both engines
# Elasticsearch refuses keyword values above 32,766 bytes, so very long fields are cut before that.
MAX_CHARS = 8000


def lucene(rule: Rule) -> list[str]:
    """The query for logs shipped by Winlogbeat, which renames many Windows fields."""
    return LuceneBackend(sysmon_pipeline() + ecs_windows()).convert(rule.collection())


class Elastic:
    def __init__(self, url: str) -> None:
        self.url = url.rstrip("/")
        self.open = urllib.request.build_opener(urllib.request.ProxyHandler({})).open  # local: no proxy

    def call(self, method: str, path: str, body: bytes | dict | None = None) -> dict:
        payload = body if isinstance(body, bytes) or body is None else json.dumps(body).encode()
        request = urllib.request.Request(f"{self.url}/{path}", payload, method=method)
        request.add_header("Content-Type", "application/x-ndjson" if isinstance(body, bytes) else "application/json")
        with self.open(request, timeout=60) as response:
            return json.load(response)

    def create(self) -> None:
        try:
            self.call("DELETE", INDEX)
        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise
        # Lower-casing at index time gives the same case-insensitive matching Sigma expects.
        text = {"type": "keyword", "normalizer": "lower"}
        self.call(
            "PUT",
            INDEX,
            {
                "settings": {
                    "number_of_replicas": 0,
                    "refresh_interval": "-1",
                    "index.mapping.total_fields.limit": 5000,
                    "analysis": {"normalizer": {"lower": {"type": "custom", "filter": ["lowercase"]}}},
                },
                "mappings": {
                    "properties": {
                        "@timestamp": {
                            "type": "date",
                            "format": "strict_date_optional_time||yyyy-MM-dd HH:mm:ss[.SSS]",
                        },
                    },
                    "dynamic_templates": [{"strings": {"match_mapping_type": "string", "mapping": text}}],
                    "date_detection": False,
                },
            },
        )

    def load(self, rows) -> int:
        total, rows = 0, iter(rows)
        while batch := list(islice(rows, 4000)):
            lines = []
            for row in batch:
                document = to_document({k: v for k, v in row.items() if k != "_uid"}) | {"_uid": row["_uid"]}
                lines += [
                    '{"index":{}}',
                    json.dumps({k: v[:MAX_CHARS] if isinstance(v, str) else v for k, v in document.items()}),
                ]
            answer = self.call("POST", f"{INDEX}/_bulk", ("\n".join(lines) + "\n").encode())
            if answer["errors"]:
                bad = next(i["index"]["error"] for i in answer["items"] if "error" in i["index"])
                raise SystemExit(f"Elasticsearch rejected an event: {bad}")
            total += len(batch)
        self.call("POST", f"{INDEX}/_refresh")
        return total

    def search(self, query: str) -> set[str]:
        body = {
            "size": 10000,
            "_source": ["_uid"],
            "query": {"query_string": {"query": query, "analyze_wildcard": True}},
        }
        hits = self.call("POST", f"{INDEX}/_search", body)["hits"]["hits"]
        if len(hits) == 10000:
            raise SystemExit("More than 10,000 hits: the comparison would be cut short.")
        return {hit["_source"]["_uid"] for hit in hits}


def compare(url: str) -> dict:
    """Load the same events into both engines and check that each rule returns the same events."""
    rules = load_rules() + load_next()
    keep, rows = required_events(rules), []

    def add(source: str, found) -> None:
        for n, event in enumerate(found):
            if (event["Channel"], event["EventID"]) in keep:
                rows.append({**event, "_uid": f"{source}#{event['RecordID']}#{n}"})

    for name in data.recordings():
        add(name, events.read_evtx(data.recording(name), keep))
    for name in data.holdout_recordings():
        add(name, events.read_otrf(data.holdout_recording(name)))
    for path in data.baseline_files(CLEAN):
        add(path.name, events.read_evtx(path, keep))
    elastic = Elastic(url)
    version = elastic.call("GET", "")["version"]["number"]
    elastic.create()
    elastic.load(rows)
    out = {"elasticsearch": version, "events": len(rows), "clean_machine": CLEAN, "rules": {}}
    db = engine.build(rows, engine.referenced_fields(rules))
    for rule in rules:
        local = {row["_uid"] for query in rule.sql for row in db.execute(query)}
        remote = set().union(*(elastic.search(q) for q in lucene(rule)))
        out["rules"][rule.slug] = {
            "sqlite": len(local),
            "elasticsearch": len(remote),
            "same": local == remote,
            "only_sqlite": sorted(local - remote),
            "only_elasticsearch": sorted(remote - local),
        }
    return out
