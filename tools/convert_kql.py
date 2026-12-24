"""Convert the rules to KQL for Microsoft Defender XDR and Sentinel, and refuse queries that cannot match.

The converter can produce a query that looks right and never returns anything. For the UAC rule it writes
RegistryKey =~ "HKEY_USERS*", where =~ means "equals", so the * is a plain character. Any query like that
is reported as broken and not saved.
"""

import json
import re
import shutil
from pathlib import Path

from sigma.backends.kusto import KustoBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.azuremonitor import azure_monitor_pipeline
from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.pipelines.windows import windows_logsource_pipeline

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "queries" / "kql"
TARGETS = {"Defender XDR": microsoft_xdr_pipeline, "Sentinel": azure_monitor_pipeline}
DEAD_WILDCARD = re.compile(r'(=~|==|startswith|endswith|contains|has)\s*@?"[^"]*\*[^"]*"')


def raw_event_query(text: str) -> str | None:
    """Sentinel keeps Sysmon and System logs in the Event table, with the fields inside an XML string.

    The ready-made converters do not cover that table, so each field the rule needs is read from the XML first.
    Security events live in another table, so rules that need them are left out.
    """
    queries = KustoBackend(sysmon_pipeline() + windows_logsource_pipeline()).convert(SigmaCollection.from_yaml(text))
    where = " or ".join(f"({q})" for q in queries) if len(queries) > 1 else queries[0]
    logs = sorted(set(re.findall(r'Channel =~ ("[^"]+")', where)))
    if '"Security"' in logs or DEAD_WILDCARD.search(where):
        return None
    where = where.replace("Channel =~", "EventLog =~")
    where = re.sub(r"EventID in~ \(([^)]*)\)", lambda m: f"EventID in ({m[1].replace(chr(34), '')})", where)
    bare = re.sub(r'"(?:[^"\\]|\\.)*"', '""', where)  # field names only, without the quoted values
    fields = dict.fromkeys(re.findall(r"\b([A-Z]\w*)(?= (?:=~|==|in~|contains|startswith|endswith|matches))", bare))
    lines = ["Event", f"| where EventLog in ({', '.join(logs)})"]
    lines += [
        f"| extend {f} = extract(@'<Data Name=\"{f}\">([^<]*)</Data>', 1, EventData)"
        for f in fields
        if f not in ("EventLog", "EventID")
    ]
    return "\n".join([*lines, f"| where {where}"])


def convert(text: str) -> dict:
    result = ready_made(text)
    if result["status"] != "converted" and (query := raw_event_query(text)):
        why = result["reason"] if result["status"] == "rejected" else "no ready-made table"
        return {"status": "converted", "target": "Sentinel", "query": query, "table": "Event", "instead_of": why}
    return result


def ready_made(text: str) -> dict:
    reasons = []
    for target, pipeline in TARGETS.items():
        try:
            queries = KustoBackend(pipeline()).convert(SigmaCollection.from_yaml(text))
        except Exception as error:  # each unsupported rule raises its own error type
            reasons.append(f"{target}: {str(error).splitlines()[0][:160]}")
            continue
        query = "\n\n".join(queries)
        if broken := DEAD_WILDCARD.search(query):
            return {"status": "rejected", "target": target, "reason": f"can never match: {broken[0]}"}
        return {"status": "converted", "target": target, "query": query}
    return {"status": "unsupported", "reason": " | ".join(reasons)}


def main() -> None:
    shutil.rmtree(OUT, ignore_errors=True)
    OUT.mkdir(parents=True)
    status = {}
    for path in sorted((ROOT / "rules").glob("*.yml")) + sorted((ROOT / "rules" / "next").glob("*.yml")):
        result = convert(path.read_text())
        if query := result.pop("query", None):
            (OUT / f"{path.stem}.kql").write_text(query + "\n")
        status[path.stem] = result
        print(f"{path.stem:30} {result['status']:12} {result.get('target', '')} {result.get('reason', '')}"[:200])
    (ROOT / "results" / "kql.json").write_text(json.dumps(status, indent=2) + "\n")


if __name__ == "__main__":
    main()
