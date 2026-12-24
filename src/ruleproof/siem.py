"""Run the converted rules in a real Elasticsearch and compare them with the local harness."""

from __future__ import annotations

import subprocess
import time
from collections import defaultdict

import orjson
import requests

from .convert import lucene_query
from .ecs import to_document
from .proof import all_detections

IMAGE = "elasticsearch:8.17.0"
CONTAINER = "ruleproof-elasticsearch"
URL = "http://127.0.0.1:9200"
BULK_BYTES = 8_000_000
MAX_TERM_CHARS = 8191  # Lucene refuses terms above 32766 bytes, which is 8191 four-byte characters

# Sigma matching ignores case. A keyword field does not, unless it has a lowercase normalizer. The
# public pySigma pipeline also expects a sub-field named "caseless" on program paths.
_LOWER = {"type": "keyword", "normalizer": "lower", "ignore_above": MAX_TERM_CHARS, "doc_values": False}
_STANDARD = {"type": "keyword", "ignore_above": 1024, "doc_values": False}  # what ECS defines
MAPPINGS = {
    "ruleproof": [
        {"paths": {"match": "executable", "mapping": _LOWER | {"fields": {"caseless": _LOWER}}}},
        {"strings": {"match_mapping_type": "string", "mapping": _LOWER}},
    ],
    "ruleproof-plain": [{"strings": {"match_mapping_type": "string", "mapping": _STANDARD}}],
}


class SiemError(Exception):
    pass


def up(heap: str = "2g") -> str:
    """Start a throwaway single-node Elasticsearch, reachable from this machine only."""
    if subprocess.run(["docker", "inspect", CONTAINER], capture_output=True).returncode != 0:
        subprocess.run(
            [
                "docker", "run", "-d", "--name", CONTAINER, "-p", "127.0.0.1:9200:9200",
                "-e", "discovery.type=single-node", "-e", "xpack.security.enabled=false",
                "-e", f"ES_JAVA_OPTS=-Xms{heap} -Xmx{heap}", IMAGE,
            ],
            check=True, stdout=subprocess.DEVNULL,
        )  # fmt: skip
    for _ in range(90):
        try:
            health = requests.get(f"{URL}/_cluster/health", timeout=2).json()
            if health["status"] in ("green", "yellow"):
                return requests.get(URL, timeout=5).json()["version"]["number"]
        except (requests.RequestException, ValueError, KeyError):
            pass
        time.sleep(1)
    raise SiemError("Elasticsearch did not become ready in 90 seconds")


def down() -> None:
    subprocess.run(["docker", "rm", "-f", CONTAINER], capture_output=True)


def _create_index(name: str, dynamic_templates: list[dict]) -> None:
    requests.delete(f"{URL}/{name}", timeout=60)
    keyword_only = {"type": "keyword"}
    body = {
        "settings": {
            "number_of_shards": 1, "number_of_replicas": 0, "refresh_interval": "-1",
            "index.mapping.total_fields.limit": 10000,
            "index.max_result_window": 100000,
            "index.translog.durability": "async",
            "analysis": {"normalizer": {"lower": {"type": "custom", "filter": ["lowercase"]}}},
        },
        "mappings": {
            "date_detection": False,
            "properties": {
                "@timestamp": {"type": "date", "ignore_malformed": True},
                "ruleproof": {"properties": {"dataset": keyword_only, "source": keyword_only}},
                "winlog": {"properties": {"record_id": keyword_only}},
            },
            "dynamic_templates": dynamic_templates,
        },
    }  # fmt: skip
    response = requests.put(f"{URL}/{name}", json=body, timeout=60)
    if not response.ok:
        raise SiemError(response.text)


def _send(index: str, lines: list[bytes]) -> int:
    response = requests.post(
        f"{URL}/{index}/_bulk", data=b"\n".join(lines) + b"\n",
        headers={"Content-Type": "application/x-ndjson"}, timeout=300,
    )  # fmt: skip
    response.raise_for_status()
    body = response.json()
    if body["errors"]:
        failed = next(i["index"]["error"] for i in body["items"] if "error" in i["index"])
        raise SiemError(f"bulk load rejected a document: {failed}")
    return len(body["items"])


class Loader:
    """Sends events to Elasticsearch in bulk while a segment is being scanned."""

    def __init__(self, dataset: str, source: str, indices: tuple[str, ...], scope: frozenset | None):
        self.dataset, self.source, self.indices, self.scope = dataset, source, indices, scope
        self.lines: list[bytes] = []
        self.size = 0
        self.count = 0

    def add(self, event: dict[str, str]) -> None:
        if self.scope is not None and (event["Channel"], event["EventID"]) not in self.scope:
            return
        body = orjson.dumps(to_document(event, self.dataset, self.source))
        self.lines += [b'{"index":{}}', body]
        self.size += len(body)
        if self.size > BULK_BYTES:
            self.flush()

    def flush(self) -> None:
        if self.lines:
            for index in self.indices:
                sent = _send(index, self.lines)
            self.count += sent
            self.lines.clear()
            self.size = 0


def rule_scope() -> frozenset[tuple[str, str]]:
    """(channel, event ID) pairs that at least one rule inspects."""
    return frozenset(
        (channel, event_id)
        for d in all_detections()
        for rule in (d.rule, d.untuned)
        for channel in rule.channels
        for event_id in rule.event_ids
    )


def prepare() -> None:
    """Create empty indices, one per field mapping."""
    for name, mapping in MAPPINGS.items():
        _create_index(name, mapping)


def check_counts(attack: int, clean: int) -> None:
    """Every event that was sent must be searchable before any query runs."""
    _check_count({"attack": attack, "clean": clean}, "ruleproof")
    _check_count({"attack": attack}, "ruleproof-plain")


def _check_count(expected: dict[str, int], index: str) -> None:
    requests.post(f"{URL}/{index}/_refresh", timeout=120).raise_for_status()
    for dataset, count in expected.items():
        found = requests.post(
            f"{URL}/{index}/_count", json={"query": {"term": {"ruleproof.dataset": dataset}}}, timeout=60
        ).json()["count"]
        if found != count:
            raise SiemError(f"{index}/{dataset}: sent {count} events but Elasticsearch holds {found}")


def query(lucene: str, dataset: str, index: str = "ruleproof") -> dict[str, list[int]]:
    """Run one converted rule and return {source: [record IDs]}."""
    hits: dict[str, list[int]] = defaultdict(list)
    body = {
        "size": 10000, "track_total_hits": True, "_source": ["ruleproof.source", "winlog.record_id"],
        "query": {"bool": {
            "must": [{"query_string": {"query": lucene, "analyze_wildcard": True}}],
            "filter": [{"term": {"ruleproof.dataset": dataset}}],
        }},
        "sort": ["_doc"],
    }  # fmt: skip
    after = None
    seen = 0
    pit = requests.post(f"{URL}/{index}/_pit?keep_alive=2m", timeout=60).json()["id"]
    body["pit"] = {"id": pit, "keep_alive": "2m"}
    while True:
        if after:
            body["search_after"] = after
        response = requests.post(f"{URL}/_search", json=body, timeout=300)
        if not response.ok:
            raise SiemError(response.text[:2000])
        page = response.json()["hits"]
        for hit in page["hits"]:
            source = hit["_source"]
            hits[source["ruleproof.source"]].append(int(source["winlog.record_id"]))
        seen += len(page["hits"])
        if not page["hits"] or seen >= page["total"]["value"]:
            break
        after = page["hits"][-1]["sort"]
    requests.delete(f"{URL}/_pit", json={"id": pit}, timeout=60)
    return {k: sorted(v) for k, v in hits.items()}


def compare(attack: dict[str, dict], clean: dict[str, dict]) -> dict[str, dict]:
    """For each rule: does Elasticsearch return exactly the events the local harness returned?"""
    report = {}
    for d in all_detections():
        entry = {}
        for variant, file in (("tuned", "rule.yml"), ("untuned", "rule.untuned.yml")):
            lucene = lucene_query(d.folder / file)
            for dataset, scanned in (("attack", attack), ("clean", clean)):
                if not scanned:
                    continue
                local = {}
                for source, result in scanned.items():
                    ids = [h[0] if isinstance(h, tuple | list) else h for h in result[variant].get(d.slug, [])]
                    if ids:
                        local[source] = sorted(ids)
                remote = query(lucene, dataset)
                entry[f"{variant}_{dataset}"] = {
                    "local": sum(map(len, local.values())),
                    "elasticsearch": sum(map(len, remote.values())),
                    "identical": local == remote,
                }
        lucene = lucene_query(d.folder / "rule.yml")
        good = {(s, i) for s, found in query(lucene, "attack").items() for i in found}
        plain = {(s, i) for s, found in query(lucene, "attack", "ruleproof-plain").items() for i in found}
        entry["plain_mapping"] = {"missed": len(good - plain), "extra": len(plain - good)}
        report[d.slug] = entry
    return report
