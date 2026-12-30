# Architecture

```
CLI (hackbot/cli.py)
  │
  ├─ target.py       workspace init/load; templates → targets/<name>/
  ├─ scope.py        ScopeGuard: allow/deny patterns, method allow-list, private-IP/DNS block,
  │                  per-host rate limit, request budget persisted in state.json
  ├─ evidence.py     EvidenceStore: op_### IDs, redacted ops JSON, INDEX.md, raw requests/bodies,
  │                  append-only logs/trace.jsonl
  ├─ http.py         HttpSession: only network client; ScopeGuard.check per hop, consumes budget,
  │                  records every request, auto-captures flags (BBCTF{...})
  │
  ├─ recon.py        bounded crawl → site-map, endpoints, forms, fingerprint, robots/sitemap,
  │                  save JS + source maps → js_analyzer.analyze_paths
  ├─ probes.py       reflection probes (safe markers), headers/cookies/CORS preflight
  ├─ analysis/
  │    ├─ js_analyzer.py  Python wrapper for tools/js_ast_analyzer (Node + Babel) + markdown report
  │    ├─ reflect.py      HTML context locator at marker offset + JSON paths + encoded variants
  │    ├─ diff.py         JSON-aware diff with default/explicit exclusions recorded
  │    └─ authz.py        expected-vs-observed authorization matrix
  ├─ vuln/
  │    ├─ validator.py    verdict engine: checks + controls + repeatability + evidence existence
  │    └─ cvss.py         CVSS 3.1 base/temporal scoring
  │
  ├─ hypotheses.py   hypothesis registry (open/in_progress/blocked/rejected/confirmed)
  ├─ agents.py       worker packet builder + optional backends (claude/codex/opencode/openai/anthropic)
  ├─ loop.py         coordinator: deterministic pipeline → seed hypotheses → bounded missions →
  │                  validate candidates → report; early stop on stalled iterations
  ├─ validation.py   file-based candidate validation → findings index
  └─ report.py       report/REPORT.md + FINDINGS.json (confirmed only, pending separated)
```

## Request path (no bypass)

1. Caller invokes `HttpSession.request(method, url, ...)`.
2. Initial URL is checked with `ScopeGuard.check` (scheme http/https, method in allow-list, matches
   `in_scope`, not in `out_of_scope`, DNS resolution doesn't hit private/loopback/link-local/reserved
   unless `allow_private_ips`, budget remaining).
3. Before each hop `ScopeGuard.consume` re-checks (including redirect targets), applies `1/max_rps`
   spacing, and increments the persistent request counter.
4. Response or error is recorded as an operation (`op_###`) with redacted headers and a body hash.
   Raw request/body go to `evidence/raw/` (gitignored, may contain credentials).
5. Flags matching `scope.flag_regex` are captured in `findings/flags.json` + trace event.

## Evidence model

- `evidence/ops/op_###.json` — redacted record (request, response status/headers/preview/hash, notes, tags, parent_id, scope decision).
- `evidence/ops/INDEX.md` — append-only markdown index.
- `evidence/raw/op_###.body` and `op_###.req.json` — exact bytes/request for replay and diffs.
- `logs/trace.jsonl` — every tool run, request, flag, loop event.
- `findings/observations.json` — probe/AST leads with op IDs, severities, optional hypothesis links.
- `findings/candidates/*.json` — proposed findings awaiting validation.
- `findings/validation/<id>.json` — validator output (verdict, reasons, required actions, checks, controls).
- `findings/<id>.json` + `findings/index.json` — confirmed findings only.

## Validator rules (code, not agent opinion)

`evaluate_finding(finding)` returns `confirmed` only when:

- at least one required check exists and **all** required checks have `passed: true`
- when `require_control` (default), at least one control exists and **all** controls passed
- `trials.attempted >= min_trials` (default 2) and `trials.consistent == trials.attempted`
- finding references at least one existing `op_###` evidence ID
- `noise`/`unstable` not set, no `blockers`/`unresolved`
- CVSS vector (if present) parses; file workflow downgrades invalid vectors

Any failed control or required check ⇒ `rejected`. Missing/unevaluated/blocked/noisy ⇒ `inconclusive`.
Warnings (e.g. check lacks expected/observed text, no per-check evidence ops) are surfaced, not hidden.

## JS AST analyzer

`tools/js_ast_analyzer/analyzer.js` (Node, `@babel/parser`, `@babel/traverse`, `@babel/types`):

- File detection: JSON → skipped; JS extensions; `.html` containing only JS (bundles) → parsed as JS;
  real HTML → inline `<script>` units parsed with correct start line offsets; external scripts listed
  as not loaded.
- Coverage per file: `checked | partial | failed | skipped` + reason + parse errors + external scripts +
  unresolved calls. Overall status reflects any gap.
- Inside message listeners: origin/source checks (exact compare vs `startsWith`/`indexOf`/truthy weak
  patterns), simple taint tracking from `event.data` through const bindings and wrapper calls into
  HTML/attribute/navigation/code-exec sinks.
- Outside handlers: network endpoints (`fetch`, XHR open, axios/jQuery), API-like string literals,
  HTML sinks, dangerous URLs, feature flags, masked secret candidates.
- Identifier resolution is scope-aware via Babel bindings; comments and strings are not executed as code.
