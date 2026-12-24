"""Build the static website from rules/, cases/, queries/ and results/. It needs no recordings."""

from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path

import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined
from markupsafe import Markup, escape

from . import data
from .queries import QUERIES
from .rules import DRAFTS, NEXT, RULES, Rule, load_next, load_rules

HERE = Path(__file__).parent / "templates"
REPO = os.environ.get("RULEPROOF_REPO", "https://github.com/vicuvi1/ruleproof")
MACHINES = {
    "win10-client": ("Windows 10", "Win 10"),
    "win2022-ad": ("Server 2022, domain controller", "2022 DC"),
    "win2022-evtx": ("Server 2022", "2022"),
    "win7-x86": ("Windows 7", "Win 7"),
    "win11-client": ("Windows 11", "Win 11"),
    "win11-client-2023": ("Windows 11, from 2023", "Win 11 ’23"),
    "win2022-0-20348-azure": ("Server 2022 on Azure", "2022 Azure"),
}
# Order for the page: credentials first, then hiding, then staying, then moving.
ORDER = [
    "lsass-memory-access",
    "lolbin-memory-dump",
    "dcsync",
    "event-log-cleared",
    "script-proxy-execution",
    "uac-bypass-registry-hijack",
    "user-environment-hijack",
    "service-runs-shell",
    "wmi-event-subscription",
    "hidden-local-account",
    "impacket-remote-exec",
    "server-process-spawns-shell",
]
SECOND = ["lsass-memory-access-v2", "scheduled-task-creation", "psexec-named-pipe", "bits-job-persistence"]
# For the list in docs/rules/: what the attacker wants, in plain words.
GOALS = {
    "Steal passwords": ["lsass-memory-access", "lsass-memory-access-v2", "lolbin-memory-dump", "dcsync"],
    "Hide": ["event-log-cleared", "script-proxy-execution"],
    "Become administrator": ["uac-bypass-registry-hijack", "user-environment-hijack"],
    "Stay on the computer": [
        "wmi-event-subscription",
        "scheduled-task-creation",
        "bits-job-persistence",
        "hidden-local-account",
    ],
    "Move to other computers": ["impacket-remote-exec", "service-runs-shell", "psexec-named-pipe"],
    "Get in through a server": ["server-process-spawns-shell"],
}


# MITRE's order. "Stealth" and "Defense Impairment" replaced "Defense Evasion" in newer versions of ATT&CK.
TACTICS = [
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "stealth",
    "defense-impairment",
    "credential-access",
    "lateral-movement",
]


def _result(name: str) -> dict:
    return json.loads((data.ROOT / "results" / f"{name}.json").read_text())


def highlight(value: object, terms: list[str], limit: int = 420) -> Markup:
    """Escape a log value and mark the parts the rule reacts to."""
    text = re.sub(r"\s*\n\s*", "  ", str(value)).strip()
    text = text[:limit] + (" [shortened]" if len(text) > limit else "")
    if not terms:
        return escape(text)
    pattern = re.compile("(" + "|".join(re.escape(t) for t in sorted(terms, key=len, reverse=True)) + ")", re.I)
    parts = pattern.split(text)
    html = Markup("").join(Markup("<mark>{}</mark>").format(p) if n % 2 else escape(p) for n, p in enumerate(parts))
    return html.replace("|", Markup("|<wbr>"))  # a call trace is a list, so let it break between items


def yaml_colour(text: str) -> Markup:
    """Small YAML highlighter: keys and comments only, so nothing distracts from the logic."""
    out = []
    for line in text.rstrip().split("\n"):
        body, _, comment = line.partition("  # ") if "  # " in line else (line, "", "")
        if line.lstrip().startswith("#"):
            out.append(Markup('<span class="c">{}</span>').format(line))
            continue
        key = re.match(r"(\s*(?:- )?)([\w|]+)(:)(.*)$", body)
        html = Markup('{}<span class="k">{}</span>{}{}').format(*key.groups()) if key else escape(body)
        out.append(html + (Markup('  <span class="c"># {}</span>').format(comment) if comment else ""))
    return Markup("\n").join(out)


def _ordered(event: dict, fields: list[str]) -> dict:
    return {k: event[k] for k in ("Channel", "EventID", "Computer", "RecordID", "Time", *fields) if k in event}


def _rule_path(slug: str) -> Path:
    return (NEXT if slug in SECOND else RULES) / f"{slug}.yml"


def _draft_path(path: Path) -> Path:
    if path.parent == RULES:
        return DRAFTS / path.name
    # Version 2 of a rule replaces the locked version 1, so that is its "before".
    return NEXT / "drafts" / path.name if "-v2" not in path.stem else RULES / f"{path.stem[:-3]}.yml"


def _rows(loaded: list[Rule], development: dict, clean: dict, titles: dict, attack: dict, kql: dict) -> dict:
    rules = {}
    for rule in loaded:
        case, per = rule.case, clean["rules"][rule.slug]
        cells = [
            {
                "id": name,
                "name": MACHINES[name][0],
                "short": MACHINES[name][1],
                "split": clean["machines"][name]["split"],
                **per[name],
            }
            for name in MACHINES
        ]
        sources: dict[str, int] = {}
        for cell in cells:
            for who, count in cell["sources"].items():
                label = who.replace("/", "\\").split("\\")[-1]
                sources[label] = sources.get(label, 0) + count
        rules[rule.slug] = {
            "slug": rule.slug,
            "short": case["short"],
            "title": rule.title,
            "level": rule.raw["level"],
            "case": case,
            "techniques": [
                {
                    "id": t,
                    "url": f"https://attack.mitre.org/techniques/{t.replace('.', '/')}/",
                    **attack["techniques"][t],
                }
                for t in rule.techniques
            ],
            "known": development["rules"][rule.slug],
            "example": _ordered(development["examples"][rule.slug], case["example"]["fields"]),
            "always": case.get("every_event_alerts", False),
            "caught": [
                {"recording": r, "title": titles.get(r) or Path(r).stem.replace("_", " ")}
                for r in case["heldout"]["caught"]
            ],
            "missed": [
                {**m, "title": titles.get(m["recording"]) or Path(m["recording"]).stem.replace("_", " ")}
                for m in case["heldout"]["missed"]
            ],
            "cells": cells,
            "tuned": sum(c["alerts"] for c in cells if c["split"] == "tuning"),
            "unseen": sum(c["alerts"] for c in cells if c["split"] == "unseen"),
            "draft": sum(c["draft_alerts"] for c in cells),
            "alerts": sum(c["alerts"] for c in cells),
            "eligible": sum(c["eligible"] for c in cells),
            "sources": sorted(sources.items(), key=lambda kv: -kv[1]),
            "yaml": yaml_colour(yaml_logic(rule.path.read_text())),
            "draft_yaml": yaml_colour(yaml_logic(_draft_path(rule.path).read_text())),
            "lucene": (QUERIES / "elasticsearch" / f"{rule.slug}.lucene").read_text(),
            "spl": (QUERIES / "splunk" / f"{rule.slug}.spl").read_text(),
            "kql": kql[rule.slug],
            "kql_text": (QUERIES / "kql" / f"{rule.slug}.kql").read_text()
            if kql[rule.slug]["status"] == "converted"
            else "",
        }
    return rules


def coverage(rows: list[dict], loaded: list[Rule], exam: list[dict], attack: dict) -> list[dict]:
    """Every technique once, under one tactic, with how many of the second lab's recordings of it were caught."""
    tactics = {r.slug: r.tactics for r in loaded}
    cells: dict[str, dict] = {}
    for row in rows:
        for t in row["techniques"]:
            cell = cells.setdefault(t["id"], {**t, "rules": [], "tactic": ""})
            cell["rules"].append(row)
            named = [x for x in tactics[row["slug"]] if x in attack["techniques"][t["id"]]["tactics"]]
            cell["tactic"] = cell["tactic"] or (named or t["tactics"])[0]
    for technique, cell in cells.items():
        tried = [i for i in exam if technique in i["techniques"]]
        if tried:
            cell["caught"], cell["total"] = sum(bool(i["caught_by"]) for i in tried), len(tried)
        else:  # the exam covers the locked rules only, so round two is counted from its own cases
            later = [r for r in cell["rules"] if r["slug"] in SECOND]
            cell["caught"] = sum(len(r["caught"]) for r in later)
            cell["total"] = cell["caught"] + sum(len(r["missed"]) for r in later)
    return [
        {
            "name": tactic.replace("-", " ").capitalize(),
            "cells": [c for _, c in sorted(cells.items()) if c["tactic"] == tactic],
        }
        for tactic in TACTICS
    ]


def context() -> dict:
    development, holdout, clean, kql, later = (_result(n) for n in ("development", "holdout", "clean", "kql", "next"))
    attack = json.loads((data.ROOT / "data" / "attack.json").read_text())
    rules = _rows(load_rules(), development, clean, holdout["titles"], attack, kql)
    second = _rows(load_next(), later, later["clean"], later["titles"], attack, kql)
    second["lsass-memory-access-v2"]["draft"] = rules["lsass-memory-access"]["alerts"]
    ordered = [rules[s] for s in ORDER]
    newer = [second[s] for s in SECOND]
    exam = holdout["exam"]
    split = {s: sum(m["events"] for m in clean["machines"].values() if m["split"] == s) for s in ("tuning", "unseen")}
    return {
        "rules": ordered,
        "second": newer,
        "coverage": coverage(ordered + newer, load_rules() + load_next(), holdout["exam"], attack),
        "wintrace": _result("wintrace"),
        "by": rules,
        "repo": REPO,
        "attack": attack,
        "holdout": holdout,
        "exam": exam,
        "caught": sum(bool(i["caught_by"]) for i in exam),
        "recordings": development["recordings"],
        "machines": [{"id": k, "name": v[0], "short": v[1], **clean["machines"][k]} for k, v in MACHINES.items()],
        "events": split | {"clean": sum(split.values())},
        "tuned": sum(r["tuned"] for r in ordered),
        "unseen": sum(r["unseen"] for r in ordered),
        "draft_tuned": sum(c["draft_alerts"] for r in ordered for c in r["cells"] if c["split"] == "tuning"),
        "elastic": _result("elastic"),
        "kql": kql,
        "sources": yaml.safe_load((data.ROOT / "data" / "sources.yml").read_text()),
        "frozen": json.loads((data.ROOT / "data" / "frozen.json").read_text()),
    }


def yaml_logic(text: str) -> str:
    """The part of a Sigma file that decides what matches."""
    lines = text.split("\n")
    start = next(n for n, line in enumerate(lines) if line.startswith("logsource:"))
    stop = next((n for n, line in enumerate(lines) if n > start and re.match(r"(falsepositives|level):", line)), None)
    return "\n".join(lines[start:stop])


def navigator(ctx: dict) -> dict:
    """An ATT&CK Navigator layer: open it at https://mitre-attack.github.io/attack-navigator/."""
    techniques: dict[str, list[str]] = {}
    for rule in ctx["rules"] + ctx["second"]:
        for technique in rule["techniques"]:
            techniques.setdefault(technique["id"], []).append(rule["short"])
    return {
        "name": "RuleProof coverage",
        "domain": "enterprise-attack",
        "versions": {"attack": ctx["attack"]["version"].split(".")[0], "navigator": "5.1.0", "layer": "4.5"},
        "description": "Techniques with at least one rule tested on a real recording. One rule does not cover a whole technique.",
        "techniques": [
            {
                "techniqueID": t,
                "color": "#2438c9",
                "enabled": True,
                "showSubtechniques": True,
                "comment": "Rules: " + ", ".join(names),
            }
            for t, names in sorted(techniques.items())
        ],
    }


def build(out: Path) -> int:
    env = Environment(
        loader=FileSystemLoader(HERE),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters |= {"n": lambda v: f"{v:,}", "hl": highlight, "file": lambda p: Path(p).name}
    ctx = context()
    out.mkdir(parents=True, exist_ok=True)
    shutil.copytree(HERE / "static", out / "static", dirs_exist_ok=True)
    (out / "attack-navigator-layer.json").write_text(json.dumps(navigator(ctx), indent=2))
    (out / "index.html").write_text(env.get_template("index.html").render(ctx, root=""))
    (out / "rules").mkdir(exist_ok=True)
    rules = ctx["rules"] + ctx["second"]
    for n, rule in enumerate(rules):
        page = env.get_template("rule.html").render(
            ctx, root="../", r=rule, later=rule in ctx["second"], prev=rules[n - 1], next=rules[(n + 1) % len(rules)]
        )
        (out / "rules" / f"{rule['slug']}.html").write_text(page)
    return len(rules) + 1


def md(text: str) -> str:
    """Plain text for a Markdown page: log text is full of characters that Markdown would eat."""
    text = re.sub(r"([\\`*_\[\]<>|~])", r"\\\1", " ".join(str(text).split()))
    return text.replace("$", "<span>$</span>") if text.count("$") > 1 else text  # GitHub reads $...$ as maths


def _lab(r: dict) -> str:
    total = len(r["caught"]) + len(r["missed"])
    return f"{len(r['caught'])} of {total}" if total else "no attack to test"


def _noise(r: dict, later: bool) -> str:
    if not r["eligible"]:
        return "no logs"
    if later:
        return f"{r['alerts']:,} on seven machines"
    return f"{r['tuned']:,} on tuned machines, {r['unseen']:,} on new ones" if r["alerts"] else "0 on seven machines"


def rule_pages() -> dict[str, str]:
    """docs/rules/: one page for each rule that can be read on GitHub, and a list of them."""
    env = Environment(  # noqa: S701  (Markdown, escaped by md)
        loader=FileSystemLoader(HERE), undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True
    )
    env.filters |= {
        "n": lambda v: f"{v:,}",
        "esc": md,
        "file": lambda p: Path(p).name,
        "line": lambda v: re.sub(r"\s*\n\s*", "  ", str(v)).strip(),
    }
    ctx = context()
    rules = ctx["rules"] + ctx["second"]
    by = {r["slug"]: r for r in rules}
    pages = {"attack-navigator-layer.json": json.dumps(navigator(ctx), indent=2) + "\n"}
    for n, r in enumerate(rules):
        later = r in ctx["second"]
        path = _rule_path(r["slug"])
        text = env.get_template("rule.md").render(
            ctx,
            r=r,
            later=later,
            lab=_lab(r),
            noise=_noise(r, later),
            width=max(map(len, r["example"])),
            logic=yaml_logic(path.read_text()).rstrip(),
            draft_logic=yaml_logic(_draft_path(path).read_text()).rstrip(),
            path=f"../../{path.relative_to(data.ROOT)}",
            prev=rules[n - 1],
            next=rules[(n + 1) % len(rules)],
        )
        pages[f"{r['slug']}.md"] = re.sub(r"\n{3,}", "\n\n", text).strip() + "\n"
    pages["README.md"] = (
        env.get_template("rules.md")
        .render(
            goals=[
                (
                    goal,
                    [
                        (r, _lab(r), f"{r['alerts']:,}" if r["eligible"] else "no logs")
                        for r in (by[slug] for slug in slugs)
                    ],
                )
                for goal, slugs in GOALS.items()
            ]
        )
        .strip()
        + "\n"
    )
    return pages


def readme_table(ctx: dict) -> str:
    """The rule table in README.md, so its numbers always come from results/."""
    rows = [
        "| Rule | ATT&CK | Second lab | Alerts, tuned machines | Alerts, new machines |",
        "|---|---|---:|---:|---:|",
    ]
    for r in ctx["rules"]:
        total = len(r["caught"]) + len(r["missed"])
        silent = "" if r["eligible"] else "no logs"
        techniques = "<br>".join(f"[{t['id']}]({t['url']})" for t in r["techniques"])
        rows.append(
            f"| [{r['short']}](docs/rules/{r['slug']}.md) | {techniques} | {len(r['caught'])} of {total} | "
            if total
            else f"| [{r['short']}](docs/rules/{r['slug']}.md) | {techniques} | no attack to test | "
        )
        rows[-1] += f"{silent or format(r['tuned'], ',')} | {silent or format(r['unseen'], ',')} |"
    return "\n".join(rows)


def second_table(ctx: dict) -> str:
    """The round two table in docs/findings.md."""
    rows = [
        "| Rule | ATT&CK | First lab | Second lab | Alerts before | Alerts after |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for r in ctx["second"]:
        total = len(r["caught"]) + len(r["missed"])
        techniques = "<br>".join(f"[{t['id']}]({t['url']})" for t in r["techniques"])
        lab = f"{len(r['caught'])} of {total}" if total else "no attack to test"
        rows.append(
            f"| [{r['short']}](rules/{r['slug']}.md) | {techniques} | {r['known']['recordings']} | {lab} | "
            f"{r['draft']:,} | {r['alerts']:,} |"
        )
    return "\n".join(rows)


def with_table(text: str) -> str:
    """A document with fresh rule tables."""
    ctx = context()
    for name, table in (("rules", readme_table(ctx)), ("next", second_table(ctx))):
        text = re.sub(
            rf"(<!-- {name} -->\n).*?(<!-- /{name} -->)", lambda m, t=table: m[1] + t + "\n" + m[2], text, flags=re.S
        )
    return text
