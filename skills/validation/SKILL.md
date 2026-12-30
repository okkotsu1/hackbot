---
name: validation
description: Adversarial validation of candidate findings: required checks, negative controls, repeatability trials, evidence existence and noise/blocker review before a finding is marked confirmed.
---

# Validation

A signal is not a finding. The validator is code (`hackbot/vuln/validator.py`) and is fail-closed.

## Before running `hackbot validate`

1. Re-read the candidate as an adversary: what else could explain the observation?
   caching, client-side only effect, victim already had access, empty 200, 302 without effect,
   reflection without execution, rate-limit/bot page, an earlier change to test data, cached DNS.
2. Required checks: each has `name`, `expected`, `observed`, `passed` (true/false), `evidence_ops`
   from `evidence/ops/INDEX.md`. At least one required check.
3. Controls: at least one (default) that **must not** show the effect, with `passed: true`
   (e.g. benign/encoded marker not executing, unauthenticated request denied, wrong-id denied,
   same-user baseline). A failed control ⇒ `rejected`.
4. Repeatability: repeat the decisive test at least twice (`trials.attempted >= 2`,
   `trials.consistent == trials.attempted`). If it is flaky/noisy, mark `noise: true` and stay inconclusive.
5. Blockers/unresolved: list anything not verified (e.g. "browser execution not verified",
   "second account unavailable") ⇒ verdict stays `inconclusive` until resolved.
6. Evidence: at least one `op_###` ID that exists in the ledger. Use `hackbot evidence` to confirm.
7. CVSS vector: compute with `hackbot cvss 'CVSS:3.1/...'`; invalid vector downgrades to inconclusive.

## Commands

```powershell
hackbot validate --target <t>                               # all findings/candidates/*.json
hackbot validate --target <t> findings/candidates/f_001.json --save
```

`--save` (default) writes confirmed findings to `findings/<id>.json` + updates `findings/index.json`
+ marks the linked hypothesis confirmed. Rejected/inconclusive stay out of the main report.

## Verdict meanings

- `confirmed`: all required checks passed, controls passed, trials repeatable, evidence exists, no blockers.
- `inconclusive`: missing checks/controls/trials/evidence, not evaluated, noise/unstable, blocker, invalid CVSS.
- `rejected`: a required check failed or a control showed the effect (false positive).
