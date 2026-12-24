<!-- Made by `ruleproof convert`. Do not edit by hand. -->
[RuleProof](../../README.md)

# All 16 rules

Each page shows a real log record, what to do first, how an attacker could avoid the rule, and every recording it was tested on. They are grouped by what the attacker wants.

- **Second lab** counts the attacks each rule was made to find, in recordings that were not used to write it.
- **Alerts** is the total on seven normal machines, where nothing bad happened. "No logs" means they never recorded the events the rule reads, so it is untested, not perfect.

{% for goal, rules in goals %}
## {{ goal }}

| Rule | What happens | Second lab | Alerts |
|---|---|---:|---:|
{% for r, lab, noise in rules %}
| [{{ r.short }}]({{ r.slug }}.md) | {{ r.case.plain | esc }} | {{ lab }} | {{ noise }} |
{% endfor %}

{% endfor %}
