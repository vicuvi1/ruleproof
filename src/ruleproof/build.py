"""Generate the detection pages, the chart, the Navigator layer and the website from the results.

Hand-written text lives in detections/<name>/notes.md. Every number comes from results/results.json.
"""

from __future__ import annotations

import json
import math
import re
import shutil
from html import escape
from pathlib import Path

import jinja2
from markdown_it import MarkdownIt
from markupsafe import Markup

from . import convert
from .data import ROOT, SOURCES
from .proof import DETECTIONS
from .verify import RESULTS

SITE = ROOT / "site"
OUTPUT = ROOT / "_site"
REPO = "https://github.com/vicuvi1/ruleproof"
NOTE_SECTIONS = ("attack", "logs", "tuning", "evasion", "triage")
TACTICS = (
    "Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access", "Lateral Movement",
)  # fmt: skip

markdown = MarkdownIt("commonmark").enable("table")


def notes(slug: str) -> dict[str, str]:
    text = (DETECTIONS / slug / "notes.md").read_text(encoding="utf-8")
    parts = re.split(r"^# (\w+)\n", text, flags=re.MULTILINE)[1:]
    found = dict(zip(parts[::2], (p.strip() for p in parts[1::2]), strict=True))
    if tuple(found) != NOTE_SECTIONS:
        raise ValueError(f"{slug}/notes.md must have the sections {NOTE_SECTIONS}, found {tuple(found)}")
    return found


def shorten(value: str, marks: list[str], keep: int = 90, limit: int = 320) -> str:
    """Trim very long field values (call traces, task XML) but always keep the highlighted parts."""
    value = re.sub(r"\s+", " ", value).strip()
    if len(value) <= limit:
        return value
    spans = [(0, keep * 2)]
    for mark in marks:
        position = value.find(mark)
        if position >= 0:
            spans.append((max(0, position - keep // 2), position + len(mark) + keep // 2))
    spans.sort()
    merged = [spans[0]]
    for start, end in spans[1:]:
        if start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    text = " … ".join(value[s:e] for s, e in merged)
    return text if merged[-1][1] >= len(value) else text + " …"


def highlighted(value: str, marks: list[str]) -> Markup:
    text = escape(shorten(value, marks))
    for mark in marks:
        text = text.replace(escape(mark), f"<mark>{escape(mark)}</mark>")
    return Markup(text)


def load() -> dict:
    results = json.loads(RESULTS.read_text(encoding="utf-8"))
    for d in results["detections"]:
        d["caught"] = sum(d["attack"][s]["events_caught"] for s in ("tune", "holdout"))
        d["malicious"] = sum(d["attack"][s]["events"] for s in ("tune", "holdout"))
        d["misses"] = [
            {"recording": r["path"], "split": r["split"], "record": int(k), "why": v}
            for r in d["recordings"] for k, v in r["miss"].items()
        ]  # fmt: skip
        d["ignored"] = [
            {"recording": r["path"], "record": int(k), "why": v}
            for r in d["recordings"] for k, v in r["benign"].items()
        ]  # fmt: skip
        d["notes"] = notes(d["slug"])
        folder = DETECTIONS / d["slug"]
        d["rule_yaml"] = (folder / "rule.yml").read_text(encoding="utf-8")
        d["untuned_yaml"] = (folder / "rule.untuned.yml").read_text(encoding="utf-8")
        d["queries"] = {
            "elasticsearch": convert.lucene_query(folder / "rule.yml"),
            "splunk": convert.splunk_query(folder / "rule.yml"),
            "sentinel": convert.sentinel_query(folder / "rule.yml"),
        }
    results["detections"].sort(key=lambda d: (TACTICS.index(d["tactic"]), d["title"]))
    results["sources"] = SOURCES
    results["totals"] = {
        "caught": sum(d["caught"] for d in results["detections"]),
        "malicious": sum(d["malicious"] for d in results["detections"]),
        "before": sum(d["clean"]["before"] for d in results["detections"]),
        "after": sum(d["clean"]["after"] for d in results["detections"]),
    }
    return results


def navigator_layer(results: dict) -> dict:
    techniques = []
    for d in results["detections"]:
        for t in d["techniques"]:
            techniques.append(
                {
                    "techniqueID": t,
                    "score": round(100 * d["caught"] / d["malicious"]),
                    "comment": f"{d['title']}: {d['caught']} of {d['malicious']} recorded malicious events caught",
                    "links": [{"label": "Proof", "url": f"{REPO}/tree/main/detections/{d['slug']}"}],
                }
            )
    return {
        "name": "ruleproof",
        "versions": {"layer": "4.5", "navigator": "5.1.0"},
        "domain": "enterprise-attack",
        "description": "Techniques with at least one tested rule. The score is the share of recorded malicious "
        "events the rule catches in this dataset. It is not the share of the technique that is covered.",
        "techniques": techniques,
        "gradient": {"colors": ["#f6c9b0", "#7cc4b8", "#0b6b60"], "minValue": 0, "maxValue": 100},
        "legendItems": [],
        "showTacticRowBackground": False,
        "selectTechniquesAcrossTactics": True,
    }


def log_width(count: int, maximum: int = 10000) -> float:
    """Percent width on a log scale where 0 stays 0."""
    return 0 if count <= 0 else min(100, 100 * math.log10(count + 1) / math.log10(maximum + 1))


def chart_svg(results: dict) -> str:
    """The README picture: one row per rule. Filled mark = caught, hollow mark = missed."""
    row, top, width = 40, 96, 1080
    rules = results["detections"]
    height = top + row * len(rules) + 56
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" role="img" '
        f'font-family="Archivo, Segoe UI, Helvetica, Arial, sans-serif" font-size="15" fill="#1c2143">',
        "<title>For each rule: recorded malicious events caught and missed, and false positives before and after tuning</title>",
        f'<rect width="{width}" height="{height}" fill="#f3f5f8"/>',
        '<text x="24" y="40" font-size="21" font-weight="700">What each rule catches, what it misses, and how noisy it is</text>',
        '<text x="24" y="78" fill="#565c7c">Rule</text>',
        '<text x="330" y="78" fill="#565c7c">Malicious events in real recordings</text>',
        '<text x="760" y="78" fill="#565c7c">False positives, before and after tuning</text>',
    ]
    for i, d in enumerate(rules):
        y = top + i * row
        middle = y + 20
        if i % 2 == 0:
            out.append(f'<rect x="12" y="{y}" width="{width - 24}" height="{row}" fill="#e8ecf2"/>')
        out.append(f'<text x="24" y="{middle + 5}" font-weight="600">{escape(short_title(d))}</text>')
        x = 334.0
        for r in d["recordings"]:
            marks = [True] * len(r["match"]) + [False] * len(r["miss"])
            for caught in marks:
                style = 'fill="#0b6b60"' if caught else 'fill="#f3f5f8" stroke="#c2410c" stroke-width="2"'
                size = 9 if caught else 7
                out.append(
                    f'<rect x="{x + (9 - size) / 2:.1f}" y="{middle - size / 2:.1f}" width="{size}" height="{size}" {style}/>'
                )
                x += 11
            x += 5 if marks else 0
        out.append(f'<text x="744" y="{middle + 5}" text-anchor="end" fill="#565c7c">{d["caught"]}/{d["malicious"]}</text>')
        c = d["clean"]
        if c["in_scope"]:
            before, after = (1.5 * log_width(c[k]) for k in ("before", "after"))
            out.append(f'<rect x="760" y="{middle - 8}" width="{before:.1f}" height="16" fill="#b9bfd3"/>')
            out.append(f'<rect x="760" y="{middle - 8}" width="{after:.1f}" height="16" fill="#1c2143"/>')
            out.append(f'<text x="{922}" y="{middle + 5}">{c["before"]:,} to {c["after"]:,}</text>')
        else:
            out.append(f'<text x="760" y="{middle + 5}" fill="#8a3a10">Not measurable: no such events</text>')
    y = top + row * len(rules) + 34
    out += [
        f'<rect x="24" y="{y - 10}" width="10" height="10" fill="#0b6b60"/><text x="40" y="{y}">Caught</text>',
        f'<rect x="111" y="{y - 9}" width="8" height="8" fill="#f3f5f8" stroke="#c2410c" stroke-width="2"/><text x="126" y="{y}">Missed</text>',
        f'<text x="200" y="{y}" fill="#565c7c">Marks are grouped by recording. Bars use a log scale. Clean logs: {results["clean"]["events"]:,} events.</text>',
        "</svg>",
    ]
    return "\n".join(out) + "\n"


def short_title(d: dict) -> str:
    return d.get("short") or d["title"]


def _environment() -> jinja2.Environment:
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(SITE / "templates"), autoescape=jinja2.select_autoescape(["html"]),
        undefined=jinja2.StrictUndefined, trim_blocks=True, lstrip_blocks=True,
    )  # fmt: skip
    env.filters.update(
        n=lambda v: f"{v:,}",
        md=lambda text: Markup(markdown.render(text)),
        mdi=lambda text: Markup(markdown.renderInline(text)),
        highlighted=highlighted,
        shorten=shorten,
        logw=log_width,
        recording=lambda p: p.rsplit("/", 1)[-1],
        source_url=lambda p: (
            f"{SOURCES['attack']['repo']}/blob/{SOURCES['attack']['commit']}/" + p.replace(" ", "%20").replace("@", "%40")
        ),
        plural=lambda n, one, many=None: one if n == 1 else (many or one + "s"),
    )
    env.globals.update(repo=REPO, short_title=short_title)
    return env


def generated_files() -> dict[Path, str]:
    """Files that are committed, so that GitHub shows them. CI checks that they are current."""
    results = load()
    env = _environment()
    files = convert.render_all()
    for d in results["detections"]:
        files[DETECTIONS / d["slug"] / "README.md"] = env.get_template("detection.md").render(d=d, r=results)
    files[ROOT / "results" / "chart.svg"] = chart_svg(results)
    files[ROOT / "results" / "navigator-layer.json"] = json.dumps(navigator_layer(results), indent=1) + "\n"
    readme = ROOT / "README.md"
    text = readme.read_text(encoding="utf-8")
    for block in re.findall(r"<!-- generated:(\w+) -->", text):
        body = env.get_template(f"readme_{block}.md").render(r=results).strip()
        text = re.sub(
            rf"(<!-- generated:{block} -->\n).*?(\n<!-- /generated:{block} -->)",
            lambda m, body=body: m.group(1) + body + m.group(2), text, flags=re.DOTALL,
        )  # fmt: skip
    files[readme] = text
    return files


def write_generated(check: bool) -> list[str]:
    stale = []
    for path, content in generated_files().items():
        if path.exists() and path.read_text(encoding="utf-8") == content:
            continue
        if check:
            stale.append(f"{path.relative_to(ROOT)} is out of date, run: ruleproof build")
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
    return stale


def build_site() -> Path:
    results = load()
    env = _environment()
    if OUTPUT.exists():
        shutil.rmtree(OUTPUT)
    shutil.copytree(SITE / "static", OUTPUT)
    pages = {"index.html": ("index.html", {}), "method/index.html": ("method.html", {})}
    for i, d in enumerate(results["detections"]):
        following = results["detections"][(i + 1) % len(results["detections"])]
        pages[f"detections/{d['slug']}/index.html"] = ("detection.html", {"d": d, "following": following})
    for target, (template, extra) in pages.items():
        path = OUTPUT / target
        path.parent.mkdir(parents=True, exist_ok=True)
        root = "../" * target.count("/") or "./"
        path.write_text(env.get_template(template).render(r=results, root=root, tactics=TACTICS, **extra), encoding="utf-8")
    shutil.copy(ROOT / "results" / "navigator-layer.json", OUTPUT / "navigator-layer.json")
    shutil.copy(RESULTS, OUTPUT / "results.json")
    return OUTPUT
