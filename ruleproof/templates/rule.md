<!-- Made by `ruleproof convert` from rules/, cases/, queries/ and results/. Do not edit by hand. -->
[RuleProof](../../README.md) / [All 16 rules](README.md)

# {{ r.short }}

{{ r.case.plain | esc }}

| ATT&CK | Severity | First lab | Second lab | Alerts on normal machines |
|---|---|---|---|---|
| {% for t in r.techniques %}[{{ t.id }}]({{ t.url }}) {{ t.name }}{{ '' if loop.last else '<br>' }}{% endfor %} | {{ r.level | capitalize }} | {{ r.known.recordings }} {{ 'recording' if r.known.recordings == 1 else 'recordings' }} | {{ lab }} | {{ noise }} |

{% if r.slug == 'lsass-memory-access' %}
> [!WARNING]
> This is the locked version that failed. [Version 2](lsass-memory-access-v2.md) fixes most of it.

{% elif later %}
> [!NOTE]
> Written in round two, after the locked test. All seven normal machines were used to tune it, so its alert count is not a test on new machines.

{% endif %}
## The alert

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/rules/{{ r.slug }}-dark.png">
  <img width="600" src="../images/rules/{{ r.slug }}-light.png" alt="Windows event {{ r.example.EventID }} from {{ r.example.Computer }}, with the parts that give the attack away marked in yellow. The same record is below as text.">
</picture>

{{ r.case.signal | esc }}

{{ r.case.example.verdict | esc }}

<details>
<summary>The same record as text</summary>

```
{% for name, value in r.example.items() %}
{{ name.ljust(width) }}  {{ value | line }}
{% endfor %}
```

From `{{ r.case.example.recording | file }}`.

</details>

## What to do first

{% for step in r.case.triage %}
{{ loop.index }}. {{ step | esc }}
{% endfor %}

## How an attacker avoids it

{% for way in r.case.evade %}
- {{ way | esc }}
{% endfor %}

## The rule

```yaml
{{ logic }}
```

[Open the full rule]({{ path }})

{{ r.case.tuning | esc }}

{{ r.case.lesson | esc }}

<details>
<summary>{{ 'Version 1, for comparison' if '-v2' in r.slug else 'The first draft' }}</summary>

```yaml
{{ draft_logic }}
```

</details>

## Results

| Normal machine | Used for | Events checked | Alerts |
|---|---|---:|---:|
{% for c in r.cells %}
| {{ c.name }} | {{ 'tuning' if later or c.split == 'tuning' else 'the locked test' }} | {{ c.eligible | n }} | {{ (c.alerts | n) if c.eligible or r.always else 'no logs' }} |
{% endfor %}

{% if r.case.clean_note is defined %}
{{ r.case.clean_note | esc }}

{% endif %}
{% if r.sources %}
<details>
<summary>What caused the {{ r.alerts | n }} {{ 'alert' if r.alerts == 1 else 'alerts' }}</summary>

| Program or user | Alerts |
|---|---:|
{% for who, count in r.sources %}
| `{{ who }}` | {{ count | n }} |
{% endfor %}

</details>

{% endif %}
**Found in the first lab**

{% for d in r.case.development %}
- `{{ d.recording | file }}`, {{ 'records' if d.records | length > 1 else 'record' }} {{ d.records | join(', ') }}{% if d.note is defined %}. {{ d.note | esc }}{% endif %}

{% endfor %}

**Found in the second lab**

{% for d in r.caught %}
- {{ d.title | esc }}
{% else %}
{{ r.case.heldout.none_because | esc }}
{% endfor %}

{% if r.missed or r.case.development_missed %}
**Not found, and why**

{% for d in r.missed %}
- {{ d.title | esc }}: {{ d.why | esc }}
{% endfor %}
{% for d in r.case.development_missed %}
- `{{ d.recording | file }}`: {{ d.why | esc }}
{% endfor %}

{% endif %}
## In your SIEM

<details>
<summary>Elasticsearch, tested on {{ elastic.events | n }} events</summary>

```lucene
{{ r.lucene | trim }}
```

</details>

<details>
<summary>Splunk, converted but not run</summary>

```spl
{{ r.spl | trim }}
```

</details>

{% if r.kql_text %}
<details>
<summary>Microsoft {{ r.kql.target }}, converted but not run</summary>

```kusto
{{ r.kql_text | trim }}
```

</details>
{% elif r.kql.status == 'rejected' %}
There is no Microsoft version. The converter produced a query with `{{ r.kql.reason | replace('can never match: ', '') }}`, which can never match, so it was rejected.
{% else %}
There is no Microsoft version. The converter does not support this rule's event type.
{% endif %}

---

Previous: [{{ prev.short }}]({{ prev.slug }}.md). Next: [{{ next.short }}]({{ next.slug }}.md).
