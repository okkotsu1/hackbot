# Playbook — supervised bug bounty workflow

## 0. Before any request

- Read the program rules from the official source and record `rules_url`, `rules_checked_at`, exact
  in-scope assets and explicit exclusions in `scope.json` / `CLAUDE.md`.
- If scope is unknown, stop. Missing information stays unknown.
- Set rate limit and request budget (`max_rps`, `max_requests`). Prefer 1–2 rps on production.

## 1. Init and recon (deterministic)

```powershell
hackbot init <target> --url https://app.example.com/ --program "..." --rules-url https://... \
  --host api.example.com --exclude /logout --account user-a --account user-b
hackbot recon --target <target>
hackbot probe --target <target>
```

Read `recon/SUMMARY.md`, `js-report.md`, `findings/observations.json`. Note coverage gaps
(skipped links, external scripts, failed parse, unresolved calls).

## 2. Seed and work hypotheses

`hackbot loop --target <target>` (no backend) runs the deterministic pipeline and writes the next
worker prompt packet. With an agent CLI installed:

```powershell
hackbot loop --target <target> --backend claude --iterations 6 --time 60
```

or one mission at a time:

```powershell
hackbot worker js --target <target> --backend codex
hackbot worker exploiter --target <target> --hypothesis h_001 --backend claude
hackbot worker validator --target <target> --finding findings/candidates/f_001.json --backend claude
```

Every worker returns a handoff: commands + op IDs, observations vs interpretation, hypotheses
updated, gaps, next mission.

## 3. Candidate finding schema

Save under `findings/candidates/<id>.json`:

```json
{
  "id": "f_001",
  "title": "Reflected XSS in search parameter q",
  "class": "xss",
  "surface": "https://app.example.com/search?q=",
  "hypothesis_id": "h_003",
  "summary": "The q parameter is reflected raw inside a script block...",
  "impact": "An attacker can execute script in a victim's session...",
  "reproduction": ["Open ...", "Observe ..."],
  "evidence": ["op_012", "op_013", "op_014"],
  "checks": [
    {"name": "script_executes", "expected": "dialog fires", "observed": "dialog fired in browser",
     "passed": true, "evidence_ops": ["op_012"], "required": true},
    {"name": "control_encoded", "expected": "benign marker is escaped/not executable",
     "observed": "...", "passed": true, "evidence_ops": ["op_013"], "required": true}
  ],
  "controls": [
    {"name": "wrong_context_control", "expected": "no execution", "observed": "no execution",
     "passed": true, "evidence_ops": ["op_014"]}
  ],
  "trials": {"attempted": 2, "consistent": 2},
  "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
  "remediation": "Context-aware output encoding..."
}
```

Validate: `hackbot validate findings/candidates/f_001.json --save` (or just `hackbot validate` to run
all candidates). Only `confirmed` goes to `findings/<id>.json` and `report/REPORT.md`.

## 4. Rules of thumb

- **Reflection is not XSS.** Prove execution/parser break-out and include a control where the effect
  does not occur (encoded/benign marker, wrong context, victim without privileges).
- **IDOR/BOLA needs two accounts** and an expectation matrix (`hackbot authz`). Verify the response
  actually contains the other user's data, not an empty 200.
- **SSRF** needs out-of-band confirmation; do not scan internal ranges; keep it to a benign callback
  or permitted test host.
- **SQLi** prefer boolean/time-based differential with controls and minimal requests; no data dumping
  beyond proof.
- **JWT/OAuth**: verify server-side enforcement with actual protected requests; client-side
  decoding/claims are not findings.
- **postMessage**: live page must load the handler; prove cross-origin effect with control origin.
- If an assumption is rejected, record it (`hypothesis update <id> --status rejected --note ...`) and
  move on; don't re-run payload variations of a dead mechanism.
- If two iterations produce no new ops/hypotheses, the loop stops early (weak target / wrong lead).

## 5. Reporting

`hackbot report --target <target>` → `report/REPORT.md`, `report/FINDINGS.json`.
Only validated findings with CVSS, reproduction, checks/controls/trials and evidence IDs are included;
pending candidates are listed separately as NOT confirmed.
