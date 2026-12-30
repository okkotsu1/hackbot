---
name: web-recon
description: Deterministic, scope-bound web recon: crawl pages, map endpoints/forms/JS, fingerprint, capture parameters and authenticated surface. Use before hypothesis testing and when expanding attack surface.
---

# Web recon

Run `hackbot recon` first; it produces `recon/SUMMARY.md`, `site-map.json`, `endpoints.json`,
`forms.json`, `fingerprint.json`, saves JS and source maps, and runs the AST analyzer.

## Read in this order

1. `recon/SUMMARY.md` — pages, API-like endpoints, params, fingerprint, skipped links, JS AST gaps.
2. `recon/endpoints.json` — every observed URL, query params, methods, op IDs, `api_like` flag.
3. `recon/forms.json` — actions, methods, field names/types (hidden inputs are not fuzzed by default).
4. `js-report.md` — network_url/api_path observations and unresolved calls.

## Manual expansion (record every request)

- Auth flows: login, register, forgot-password, OAuth callbacks, invite links. Record redirect chain
  and cookies with op IDs.
- Parameter discovery: for GET endpoints without params, try one safe alphanumeric marker on likely
  names (`q`, `id`, `page`, `url`, `path`, `file`, `next`, `redirect`, `callback`) via
  `hackbot request GET ...` or the reflection probe. Stop after a few knobs.
- Hidden routes: check links in JS (`network_url`, `api_path`), robots.txt, sitemap, manifest,
  source maps (saved under `js/maps/`).
- Roles: compare pages seen as each test account (labels only in notes, never credentials).
- Fingerprint validation: headers (`server`, `x-powered-by`), cookies, generator, error pages; record
  hints as hints, not facts.

## Output discipline

Update `APPLICATION.md` rows with observed facts + `op_###` IDs. New leads → `hackbot hypothesis add`.
Do not auto-crawl logout/delete/reset/revoke-looking links. Keep within `max_pages` / budget.
