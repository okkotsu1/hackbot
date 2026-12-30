---
name: js-analysis
description: AST-first review of saved JavaScript/HTML using the Babel analyzer's observations and coverage gaps; covers postMessage, DOM sinks, endpoints, secrets, source maps. Use after recon or when a JS asset/behavior is in scope.
---

# JavaScript analysis (AST-first)

Never start JS review with grep/regex. Run:

```powershell
hackbot js --target <t>                       # all saved JS + recon pages inline scripts
hackbot js --target <t> js/foo.js             # specific saved file (or path)
hackbot js --target <t> --url https://.../app.js   # fetch in-scope script, then analyze
```

Read `js-report.md` (human) and `js-report.json` (full observations). Start with coverage:

- `failed` files: fix/obtain syntax; do not guess content.
- `partial`: external scripts not loaded, inline units failed — fetch missing scripts or record gap.
- `skipped`: JSON data / non-JS script types — confirm they are really data, not disguised JS.
- `unresolved`: identifiers without local binding (calls into other chunks/loaders) — resolve by
  fetching those chunks or note limitation.

## Observation types and how to use them

| Type | Meaning | Next step |
| --- | --- | --- |
| `postmessage_listener` | `message` handler found; records origin/source checks (exact vs weak/none) and handler line | If no exact origin check, look for sinks in `taint_leads`; confirm live page loads this handler. |
| `tainted_html_sink` / `tainted_attribute_sink` / `tainted_navigation_sink` / `tainted_code_exec_sink` | event.data (possibly via const/wrapper) reached a sink | Highest priority lead. Verify live reachability + prove cross-origin effect with control. |
| `postmessage_send` | `postMessage` call, target origin (`*` is wildcard) | Check if message payload includes sensitive data (tokens, PII) and receiver origin. |
| `network_url` / `api_path` | fetch/XHR/axios/jQuery URLs or API-like strings | Add to endpoint testing; check authz and params. |
| `secret` | masked candidate secret literal (kind, sha prefix) | Verify validity within rules; never use another user's key. |
| `html_sink` / `dangerous_url` / `code_exec_sink` | sink without message taint (possibly static or from another source) | Trace input source manually (URL, storage, DOM). |
| `feature_flag` | flag-like identifiers/strings | Look for server-side enforcement gaps. |

## Source maps

Recon saves referenced `.map` files to `js/maps/`. If `sourcesContent` exists, extract original
sources (or note paths) and run `hackbot js` on them for better line context.

## Pitfalls

- Comments/strings are not code (the AST tool ignores them; do not "find" calls in comments).
- Same identifier in different scopes is resolved per binding; verify the exact observation line.
- An unloaded external script is a gap, not a clean result.
- Taint is intentionally simple: it tracks `event.data`, `location.*`, `document.URL/referrer`,
  `localStorage/sessionStorage.getItem`, `URLSearchParams.get`, wrappers like `decodeURIComponent`/`atob`,
  `this` params and const bindings. Other sources (DOM clobbering, `window.name`, imported helpers)
  need manual trace.
