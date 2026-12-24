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

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "queries" / "kql"
TARGETS = {"Defender XDR": microsoft_xdr_pipeline, "Sentinel": azure_monitor_pipeline}
DEAD_WILDCARD = re.compile(r'(=~|==|startswith|endswith|contains|has)\s*@?"[^"]*\*[^"]*"')


def convert(text: str) -> dict:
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
    for path in sorted((ROOT / "rules").glob("*.yml")):
        result = convert(path.read_text())
        if query := result.pop("query", None):
            (OUT / f"{path.stem}.kql").write_text(query + "\n")
        status[path.stem] = result
        print(f"{path.stem:30} {result['status']:12} {result.get('target', '')} {result.get('reason', '')}"[:200])
    (ROOT / "results" / "kql.json").write_text(json.dumps(status, indent=2) + "\n")


if __name__ == "__main__":
    main()
