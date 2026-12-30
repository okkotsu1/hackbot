---
name: reporting
description: Produce concise, reproducible bug bounty / CTF reports from validated findings only, with evidence op IDs, checks/controls, CVSS and remediation.
---

# Reporting

Run `hackbot report --target <t>` → `report/REPORT.md` and `report/FINDINGS.json`.

## Structure per validated finding

- **Title**: class + location (e.g. "Reflected XSS via `q` on /search")
- **Class / Severity / CVSS vector**
- **Surface**: exact URL/method/parameter.
- **Summary**: what the bug is in 2–4 sentences.
- **Impact**: what an attacker gains, grounded in what checks demonstrated.
- **Reproduction**: numbered, minimal, reproducible steps; mention accounts/roles and test objects.
- **Evidence**: `op_###` IDs, saved file paths; raw secrets redacted.
- **Checks / Controls / Repeatability**: from validator output.
- **Remediation**: specific and practical.

## Rules

- Only validator-`confirmed` findings appear in the main findings section. Pending candidates are
  listed separately as unvalidated and must not be submitted.
- Do not paste credentials, cookies, tokens, other users' PII, or unnecessarily large response bodies.
- Distinguish observed vs inferred; keep scope/rules checked date in the report header.
- Include coverage gaps (crawl skipped links, JS AST failed/partial files, unresolved calls) so the
  reader knows what was not reviewed.
- For CTF labs, list captured flags with op IDs/URLs but NEVER share instance URLs/flags publicly.
