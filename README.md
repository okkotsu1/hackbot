# hackbot

Supervised, evidence-first security research harness for **authorized bug bounty** and
**Blackbox Arena CTF** web targets, built from the design lessons in
[Building hackbot v1](https://nalchhen.com/posts/building-hackbot-v1/) and the sources it links
(see [`docs/SOURCES.md`](docs/SOURCES.md)).

It is not a one-shot scanner. It is a small operating system for agentic testing:

- a hard **scope guard** in front of every request (allow-list, exclusions, SSRF/private-IP block, rate limit, request budget)
- an **evidence ledger** where every request/tool run gets an `op_###` ID and is written to disk (always keep logs)
- **deterministic tools first**: Babel **AST** JavaScript analysis with coverage reporting, reflection context classifier, JSON-aware response diff, authorization matrix, CVSS 3.1 calculator, and a **validator verdict engine written in code**
- a **coordinator/worker** split with files as memory: hypotheses registry, target brief, notes, session index, prompt packets and optional CLI/API agent backends
- a **Ralph-style loop** with iteration/time budgets and early stop on stalled/weak targets
- **skills** for each bug class, validation, reporting and CTF labs

> Use only against assets you are explicitly authorized to test. The scope guard is a safety net,
> not a substitute for reading the actual program rules.

## Quick start

```powershell
cd C:\Users\shiva\hackbot
python -m pip install -r requirements.txt
cd tools\js_ast_analyzer; npm install; cd ..\..

# create a target workspace (private, gitignored)
python -m hackbot init example --url https://app.example.com/ --program "Example BB" --rules-url https://example.com/rules

# deterministic pipeline
python -m hackbot recon --target example
python -m hackbot probe --target example
python -m hackbot loop --target example          # writes hypotheses + worker prompt packet(s)

# run a worker packet by hand, or with an installed agent CLI:
python -m hackbot worker exploiter --target example --hypothesis h_001 --backend claude
# or in the target folder: claude / codex / opencode reading sessions/prompts/<packet>.md
```

Install once as a command if you like: `pip install -e .` then use `hackbot ...` instead of `python -m hackbot ...`.

## Commands

| Command | Purpose |
| --- | --- |
| `hackbot init <name> --url <url>` | Create a target workspace (`scope.json`, target brief, templates, dirs). |
| `hackbot targets` / `hackbot use <name>` / `hackbot show` | Manage and inspect workspaces. |
| `hackbot request <METHOD> <url-or-path>` | Scope-guarded request; prints `op_###`, saves evidence, auto-captures flags. |
| `hackbot recon` | Bounded crawl, forms/endpoints map, fingerprint, save JS + source maps, run AST analyzer. |
| `hackbot js [paths...] [--url <js-url>]` | Babel AST analysis of saved JS/HTML/inline scripts; reports checked/partial/failed/skipped + unresolved calls. |
| `hackbot probe` | Reflection probes (safe alphanumeric markers), security headers, cookie flags, CORS reflection. |
| `hackbot reflect <op_id> <marker>` | Classify where/how a marker is reflected (HTML text, attribute, script, comment, JSON, encoded forms). |
| `hackbot diff --op-a op_1 --op-b op_2` | JSON-aware / text diff with default dynamic-field exclusions recorded. |
| `hackbot authz matrix.json` | Evaluate expected-vs-observed authorization matrix. |
| `hackbot cvss 'CVSS:3.1/...'` | CVSS v3.1 base + temporal score and severity. |
| `hackbot validate <candidate.json>` | Code-based verdict: `confirmed` / `inconclusive` / `rejected`. |
| `hackbot hypothesis add|list|update|show` | Hypothesis registry with evidence for/against. |
| `hackbot worker <role> [--backend ...]` | Write a prompt packet; optionally run Claude Code, Codex, OpenCode, or an OpenAI/Anthropic-compatible API. |
| `hackbot loop` | Coordinator loop with budgets, mission selection, early stop, validation and report. |
| `hackbot keepalive` | Periodic scope-checked GET pings (no LLM calls) to keep an idle-timed lab instance alive. |
| `hackbot report` | `report/REPORT.md` + `report/FINDINGS.json` from validated findings only. |
| `hackbot obs` / `flags` / `evidence [op_id]` / `export` | Inspect observations, flags, operation records; export redacted bundle. |

## How this follows the article

| Article lesson | Where it lives |
| --- | --- |
| Scope guard first; missing scope stays unknown | `hackbot/scope.py`; every request goes through `ScopeGuard.consume`; redirects are re-checked per hop. |
| Evidence ledger, op IDs, keep logs | `hackbot/evidence.py`: `evidence/ops/op_###.json`, `evidence/ops/INDEX.md`, `evidence/raw/` (private), `logs/trace.jsonl`. |
| AST-first JS analysis with coverage | `tools/js_ast_analyzer/analyzer.js`: Babel parser/traverse, `.html` JS detection, inline scripts, scope-aware resolution, **checked/partial/failed/skipped + unresolved**; never grep-first. |
| Reflection parser | `hackbot/analysis/reflect.py`: HTML tokenizer-style context at marker index + JSON path + encoded variants. |
| Authorization matrix | `hackbot/analysis/authz.py`: expected vs observed cells, `bypass_suspected` is a lead only. |
| Response diff | `hackbot/analysis/diff.py`: JSON-aware, records excluded dynamic fields and exclusions. |
| Validator is mainly code | `hackbot/vuln/validator.py`: required checks, controls, repeatability, existing evidence IDs, blockers/noise => verdict. |
| CVSS 3.1 script | `hackbot/vuln/cvss.py`: FIRST formulas incl. scope-changed + temporal. |
| Coordinator/worker, context engineering | `hackbot/agents.py` prompt packets, `hackbot/loop.py`, target files (`CLAUDE.md`, `NOTES.md`, `APPLICATION.md`, `hypotheses.json`, `sessions/INDEX.md`). |
| Keep hacking, stop weak targets | `hackbot/loop.py`: budgets, one mission per iteration, early stop after 2 stalled iterations. |
| Validate adversarially | `validator` worker role + dedicated control/trial requirements; `skills/validation/SKILL.md`. |
| Skills from trusted sources | `skills/*/SKILL.md` with OWASP/PortSwigger/Black Hat GraphQL/PORT SWIGGER references. |

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/PLAYBOOK.md`](docs/PLAYBOOK.md),
[`docs/BLACKBOX_ARENA.md`](docs/BLACKBOX_ARENA.md), and [`docs/SOURCES.md`](docs/SOURCES.md).

## Blackbox Arena CTF

```powershell
python -m hackbot init bb-<lab> --url <YOUR_INSTANCE_URL> --variant blackbox-arena --program "Blackbox Arena CTF" --allow-private
# fill scope.json if the lab card lists extra hosts
# in a second terminal: keep the instance alive during rate-limit waits
python -m hackbot keepalive --target bb-<lab> --interval 300
python -m hackbot loop --target bb-<lab> --backend claude --iterations 8 --time 90
python -m hackbot flags --target bb-<lab>
```

Rules built into the harness: 4 flags per lab earned in order, own instance only, 90 min per start
(extend up to 4h), 12 instance-hours/day, no DoS, agents/scanners allowed, one lab at a time.
The HTTP session auto-captures `BBCTF{...}` flags into `findings/flags.json` with the operation ID and URL.
Details: [`docs/BLACKBOX_ARENA.md`](docs/BLACKBOX_ARENA.md).

## Tests

```powershell
python -m pytest                         # Python tests
node tools\js_ast_analyzer\test.js       # JS AST analyzer tests
```

## Target workspace layout

```
targets/<name>/
  scope.json               # enforced: in_scope, out_of_scope, methods, rps, budget, flag regex
  CLAUDE.md / AGENTS.md    # target brief (scope + rules + how to work)
  APPLICATION.md           # observed app understanding with op IDs
  NOTES.md                 # current question/next step
  hypotheses.json          # hypothesis registry
  sessions/INDEX.md        # session/worker transcript index (prompts/ gitignored)
  evidence/ops/INDEX.md    # operation index; ops/op_###.json redacted records
  evidence/raw/            # raw requests + response bytes (gitignored, may contain secrets)
  recon/                   # SUMMARY.md, site-map.json, endpoints.json, forms.json, fingerprint.json, pages/
  js/, js-report.md/.json  # saved scripts, source maps, AST report with coverage gaps
  findings/                # observations.json, candidates/, validation/, confirmed, flags.json, index.json
  matrix/, report/, logs/  # authz matrices, REPORT.md, trace.jsonl
```
