---
name: ssti
description: Template injection testing for server-side template engines with arithmetic/string proof, controls, and least-harm payloads. Use for templates, previews, emails, PDFs, error pages and user-controlled names.
---

# SSTI

1. Identify likely template inputs: page/email/PDF/report previews, notifications, custom fields,
   filename templates, 404/error messages, `name`/`message`/`subject` params.
2. Send a benign expression probe (`{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `#{7*7}`, `*{7*7}`) one engine
   family at a time and look for `49` in the response or side effect.
3. Confirm with a second distinct expression (e.g. `{{7*'7'}}` or string concat) so a literal
   reflection cannot fake the result. Controls: literal text `{{7*7}}` in a non-template field, and
   escaped/encoded expression that must stay `{{7*7}}`.
4. Prove impact minimally (e.g. server-side multiplication result, not RCE beyond a harmless read
   proof allowed by scope). Never run destructive template commands.
5. At least 2 consistent trials; record responses/diffs as op IDs.

Candidate: class `ssti`; checks (expression_evaluated, second_expression_consistent), controls
(non_template_field_literal, encoded_probe_not_evaluated), trials, evidence ops, cvss.
