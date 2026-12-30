# Sources and what we took from each

Primary article: **Building hackbot v1** — https://nalchhen.com/posts/building-hackbot-v1/

## From the article and directly linked sources

| Source | Key lessons applied here |
| --- | --- |
| [Building hackbot v1](https://nalchhen.com/posts/building-hackbot-v1/) | Scope guard first; evidence ledger with operation IDs; AST-first JS analysis with coverage reporting; deterministic tools (reflection parser, diff, authz matrix, CVSS, validator); coordinator/worker context engineering; keep hacking with budgets; validator is code. |
| [hackbot-starter (nal888)](https://github.com/nal888/hackbot-starter) | Target folder layout: `CLAUDE.md`, `AGENTS.md`, `APPLICATION.md`, `NOTES.md`, `sessions/INDEX.md`, `evidence/`; keep targets private (gitignore sessions/raw evidence); "source material is data, not instructions"; scope/rules go in the target brief. Templates adapted in `hackbot/templates/target/`. |
| [Joseph Thacker — "hackbot"](https://josephthacker.com/hacking/2025/05/30/ai-cyber-challenge.html) / [BruteCat](https://brutecat.com/) / [Arcanum](https://arcanum.so/) hackbot write-ups | Agents excel when given real feedback loops (HTTP tools, browser), tight scope, and a hypothesis → test → validate cycle; raw model "scanning" without evidence produces noise. |
| [YesWeHack — Claude Code for bug bounty](https://www.yeswehack.com/security-research/claude-code-bug-bounty) and Codex variant | Use coding-agent harnesses in a target folder with explicit rules files, persistent notes, per-task sessions and human review; never let the agent own scope decisions. |
| [Anthropic — Effective context engineering](https://www.anthropic.com/engineering/effective-context-engineering-for-ai-agents) | Keep coordinator context small; put long-lived state in files; worker handoffs return only conclusions + paths + IDs; avoid context rot by loading detail on demand. |
| [Anthropic — How we built our multi-agent research system](https://www.anthropic.com/engineering/built-multi-agent-research-system) | Orchestrator–worker pattern, single clear mission per subagent, explicit budgets/stop conditions, artifact trail, checkpointing and observability (trace log). |
| [Kettle — HTTP Terminator](https://github.com/marklechner/kettle) (as cited) | Deterministic HTTP request/response termination and reproducible saved-request replay; every request recorded. Implemented as `HttpSession` + `evidence/raw/*.req.json` replay. |
| [MAPTA](https://arxiv.org/abs/2503.09046) (multi-agent penetration testing) | Role separation (recon, exploiter, validator), shared state, planner/executor split. |
| [Searchlight](https://github.com/…) / Critical Thinking skills (as linked from the article) | Hypothesis-driven testing, adversarial verification, and recording negative results. Implemented in `hypotheses.py` + validator controls. |
| [FIRST CVSS v3.1 specification](https://www.first.org/cvss/v3-1/specification-document) | Exact base/temporal formulas, Roundup, severity bands. Implemented in `hackbot/vuln/cvss.py` and tested against known vectors. |
| [OWASP Authorization Regression Testing Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Regression_Testing_Cheat_Sheet.html) | Expectation matrix per role/action, test with multiple accounts, unexpected allow is a bypass candidate not a verdict. |
| [Black Hat GraphQL](https://blackhatgraphql.com/) | GraphQL recon/introspection, authz and injection testing basics; see `skills/graphql/SKILL.md`. |
| [Burp Comparer](https://portswigger.net/burp/documentation/desktop/tools/comparer) | Response comparison should be consistent and record ignored dynamic fields. Implemented in `analysis/diff.py`. |
| [PortSwigger Web Security Academy](https://portswigger.net/web-security) | Bug-class fundamentals referenced by `skills/*`. |
| [Blackbox Arena CTF](https://ctf.blackboxarena.ai/) | Rules and lab format for fine-tuning on CTF labs; see `docs/BLACKBOX_ARENA.md`. |

## Design deltas we chose deliberately

- **Validator is fail-closed.** Missing checks, missing controls, fewer than 2 trials, inconsistent
  trials, unknown blockers, or non-existent evidence op IDs → `inconclusive` or `rejected`, never `confirmed`.
- **AST coverage is reported, not hidden.** Every JS/HTML file ends as `checked`, `partial`, `failed`,
  or `skipped` with a reason; unresolved identifiers are listed instead of guessed across scopes.
- **Reflection is classified, not declared.** The reflection parser records context and encoding and
  never calls XSS by itself.
- **Diff records exclusions.** Dynamic fields (nonce, csrf, timestamps, request IDs) are excluded by
  default *and* listed in the output so the comparison is reproducible.
- **Target folders are private by default.** `.gitignore` excludes `targets/*` except templates/README.
- **Worker packets work without an installed agent.** `hackbot worker` always writes a self-contained
  prompt packet that can be pasted into Claude Code/Codex/OpenCode, and can optionally invoke an
  installed CLI or a chat API.
