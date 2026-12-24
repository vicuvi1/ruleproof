"""The README and docs are written by hand, so these tests compare every number and link in them with the results."""

import re

import pytest

from ruleproof import cli, data, site

RULE_PAGES = sorted(f"docs/rules/{p.name}" for p in (data.ROOT / "docs" / "rules").glob("*.md"))
PAGES = ["README.md", "docs/examples.md", "docs/write-up.md", "lab/README.md", *RULE_PAGES]


def read(name):
    return (data.ROOT / name).read_text()


@pytest.mark.parametrize("name", ["README.md", "docs/write-up.md"])
def test_tables_are_up_to_date(name):
    assert site.with_table(read(name)) == read(name), "run `ruleproof convert`"


def test_rule_pages_are_up_to_date():
    saved = {p.name: p.read_text() for p in (data.ROOT / "docs" / "rules").iterdir()}
    assert saved == site.rule_pages(), "run `ruleproof convert`"
    assert len(saved) == len(site.ORDER + site.SECOND) + 2
    assert sorted(slug for slugs in site.GOALS.values() for slug in slugs) == sorted(site.ORDER + site.SECOND)


def test_numbers_in_the_text_match_the_results():
    ctx, wintrace = site.context(), cli._load("wintrace")
    lsass, second = ctx["by"]["lsass-memory-access"], ctx["second"][0]
    top = [count for _, count in lsass["sources"][:2]]
    missed = len(ctx["exam"]) - ctx["caught"]
    never = [t for tactic in ctx["coverage"] for t in tactic["cells"] if not t["total"]]
    remote = sum(not i["caught_by"] and {"T1047", "T1021.002"} & set(i["techniques"]) != set() for i in ctx["exam"])
    newer = wintrace["rules"][second["slug"]]
    facts = {
        "README.md": [
            f"run on {ctx['recordings']} public attack recordings",
            f"went from {ctx['draft_tuned']:,} alerts to {ctx['tuned']}.",
            f"out of {ctx['elastic']['events']:,}",
            f"caught {ctx['caught']} of {len(ctx['exam'])} attacks, and one rule raised {lsass['unseen']:,} alerts",
            f"The {ctx['caught']} of {len(ctx['exam'])} above",
            f"had raised {lsass['tuned']} alerts before. On the new machines it raised {lsass['unseen']:,}",
            f"It raised {second['alerts']} alerts on the same machines",
        ],
        "docs/write-up.md": [
            f"caught {ctx['caught']} of {len(ctx['exam'])}. |",
            f"from {ctx['draft_tuned']:,} to {ctx['tuned']} on three normal machines",
            f"one rule raised {lsass['unseen']:,}",
            f"Version 2 raised {second['alerts']} false alarms on all seven",
            f"for all {len(ctx['elastic']['rules'])} rules",
            f"| {ctx['recordings']} recordings | Writing",
            f"| {ctx['events']['tuning']:,} events | Tuning",
            f"| {ctx['events']['unseen']:,} events | Testing",
            f"| {ctx['holdout']['recordings']} recordings | Testing",
            f"raised {lsass['tuned']} alerts on the machines I tuned on",
            f"This one rule raised {lsass['unseen']:,} alerts",
            f"Process Explorer caused {top[0]:,} LSASS alerts, an Avast installer {top[1]:,}",
            f"caused {sum(top) / lsass['alerts']:.0%} of the alerts",
            f"{ctx['by']['uac-bypass-registry-hijack']['draft']:,} false alarms",
            f"{ctx['caught']} are filled and {missed} are empty",
            f"{ {11: 'Eleven'}[remote] } of the {missed} misses are remote execution",
            f"raised {sum(second['known']['other_matches'].values())} alerts outside",
            f"{len(ctx['attack']['techniques'])} techniques.",
            f"{ {7: 'Seven'}[len(never)] } techniques were only tested in the first lab",
            f"| Both raised an alert | {wintrace['both']} |",
            f"| Only RuleProof | {wintrace['only_ruleproof']} |",
            f"| Only WinTrace | {wintrace['only_wintrace']} |",
            f"| Neither | {wintrace['neither']} |",
            f"{newer['wintrace']} of {newer['recordings']}, against {newer['ruleproof']} for version 2",
        ],
        "docs/examples.md": [
            f"It also raised {lsass['alerts']:,} alerts on seven normal machines",
            f"raised {second['alerts']} on the same machines",
        ],
    }
    assert [(page, fact) for page, wanted in facts.items() for fact in wanted if fact not in read(page)] == []
    for slug in ("uac-bypass-registry-hijack", "impacket-remote-exec", "psexec-named-pipe"):
        assert wintrace["rules"][slug]["wintrace"] == 0


def anchors(text):
    """The names GitHub gives to headings."""
    titles = re.findall(r"^#+ (.+)$", re.sub(r"```.*?```", "", text, flags=re.S), re.M)
    return {re.sub(r"[^\w\- ]", "", t.lower()).replace(" ", "-") for t in titles}


@pytest.mark.parametrize("name", PAGES)
def test_links_and_pictures_work(name):
    page, text = data.ROOT / name, re.sub(r"```.*?```", "", read(name), flags=re.S)
    for link in re.findall(r"\]\(([^)\s]+)\)|(?:src|srcset)=\"([^\"]+)", text):
        target, _, anchor = "".join(link).partition("#")
        if target.startswith("http"):
            continue
        file = (page.parent / target).resolve() if target else page
        assert file.exists(), target
        if anchor:
            assert anchor in anchors(file.read_text()), f"{target}#{anchor}"
    pictures = re.findall(r"!\[([^\]]*)\]", text) + re.findall(r"<img [^>]*alt=\"([^\"]*)", text)
    assert all(len(alt) > 40 for alt in pictures), "every picture needs a real description"


def test_no_picture_is_left_over():
    used = set(re.findall(r"images/([\w/-]+\.\w+)", "".join(map(read, PAGES))))
    folder = data.ROOT / "docs" / "images"
    saved = {p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file()}
    assert saved - used == {"social-preview.png"}


def test_the_write_up_page_has_every_section_and_chart():
    page = site.write_up()
    assert [p["figure"] for p in page["parts"] if p["figure"]] == list(site.FIGURES.values())
    html = "".join(p.get("html", "") for p in page["parts"])
    assert html.count("<h2") == len(page["sections"]) == read("docs/write-up.md").count("\n## ")
    assert "<picture" not in html and 'href="../' not in html


def test_attack_or_normal_uses_real_rules_and_the_readme_gives_the_right_score():
    rounds = site.play_rounds()
    slugs = set(site.ORDER + site.SECOND)
    for r in rounds:
        assert r["answer"] in ("attack", "normal")
        assert r["rule"] in slugs
        assert r["early"] is not None
        shown = " ".join(str(v) for v in r["event"].values())
        assert all(mark in shown for mark in r["highlight"]), r["record"]
        assert ("recording" in r and r["recording"] != "") == (r["answer"] == "attack"), "attacks come from the labs"
    words = {2: "two", 4: "four", 5: "five"}
    now, early = (sum(r[f"{v}_right"] for r in rounds) for v in ("now", "early"))
    assert f"Judge {words[len(rounds)]} real log records" in read("README.md")
    assert f"get {words[now]} of them right, and their first versions got {words[early]}" in read("README.md")
