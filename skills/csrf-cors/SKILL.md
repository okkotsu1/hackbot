---
name: csrf-cors
description: CSRF and CORS misconfiguration testing with real cross-origin conditions, SameSite/cookie analysis, and server-side enforcement proof. Use when state-changing requests lack tokens or CORS preflight reflects origins.
---

# CSRF / CORS

## CORS

1. Run `hackbot probe --only headers` (or `probe`) on key pages; it sends one `OPTIONS` with a benign
   external Origin and records `ACAO`/`ACAC`.
2. If `Access-Control-Allow-Origin` reflects an arbitrary Origin or `*` with credentials:
   - confirm on an **authenticated** sensitive GET (your own account data) that a response with the
     external Origin still returns data; check `Vary: Origin` too.
   - controls: a different unreflected Origin (should not get ACAO), no Origin, and same-origin.
   - Browser PoC concept (fetch with credentials from attacker origin) plus captured ACAO/ACAC/body.
3. Wildcard `*` without credentials is usually not a finding. Reflected origin without credentials
   may still be low impact unless data is sensitive.

## CSRF

- State-changing requests (POST/PUT/PATCH/DELETE, settings, email change, password change, API keys)
  with cookie auth and no anti-CSRF token (or token not validated).
- Check SameSite attribute on session cookie (cookie observation from probe). `SameSite=Lax` blocks
  cross-site POST; GET state changes are still CSRF-able.
- Prove with a cross-origin HTML form PoC in a browser/test page; confirm the side effect happened
  on a test object and revert it. Controls: same request without cookie fails; with token required
  fails when token omitted.
- JSON-content-type endpoints are not form-CSRF-able unless content-type is accepted as text/plain
  or via method override.

Candidate class `cors`/`csrf`; checks, controls, trials, evidence ops, conservative CVSS.
