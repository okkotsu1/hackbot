---
name: sqli
description: Low-noise SQL injection detection and validation with boolean/time differentials, controls and evidence discipline. Use for query params, JSON fields, headers forwarded to queries, sort/order and login forms.
---

# SQL injection

## Detection strategy (minimal requests)

1. Baseline the parameter with a normal value; record status, length, body hash/structure with op IDs.
2. Try a single quote or double quote and look for: DB error text, status/length/structure change,
   or stable time delay (e.g. DB-specific benign sleep) vs baseline.
3. Confirm with **paired differential tests**:
   - Boolean: `' AND '1'='1` vs `' AND '1'='2` (same response for true/baseline, different for false).
   - Time: delay payload vs immediate payload; measure multiple runs; only count large consistent gaps.
   - Numeric/JSON context: adapt quoting/parens; for ORDER BY use column index / expression tests.
4. Controls: URL-encoded/inert value (`'` replaced), nonexistent parameter name, and the false
   condition must NOT behave like the true condition.
5. Run at least 2 trials each for true/false or delay; avoid `sqlmap --risk/level` high settings and
   never dump tables beyond proof.

## Candidate

class `sqli`; checks (boolean_or_time_differential_reproduced, control_inert_value_no_effect),
controls, trials, evidence op IDs. Impact depends on DB privileges; be conservative in CVSS unless
read/write is actually demonstrated. Never retrieve password hashes/PII beyond what proves the injection.
