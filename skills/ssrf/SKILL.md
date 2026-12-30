---
name: ssrf
description: Safe SSRF testing for URL-fetching features with out-of-band confirmation, controls and strict scope discipline. Use when parameters, webhooks, imports, previews or redirects accept URLs/hosts.
---

# SSRF

## Where to look

- Parameters/fields named `url`, `uri`, `link`, `src`, `dest`, `redirect`, `callback`, `webhook`,
  `feed`, `image`, `avatar`, `import`, `proxy`, `preview`, `fetch`, `host`, `domain`, `path`.
- PDF/image renderers, link previews, webhooks, OAuth metadata/JWKS URLs, admin importers, file
  upload-by-URL.
- JS `network_url` observations showing server-side proxy endpoints.

## Testing safely

1. Baseline with a benign same-scope URL and record response + timing + size + op ID.
2. Use your own controlled callback (e.g. a request bin or local listener reachable from the target
   only if allowed) to prove the server made the request. Never scan internal ranges or hit cloud
   metadata endpoints unless the program explicitly allows a benign proof.
3. Try parser tricks one at a time: scheme changes (`gopher://`, `file://`, `dict://`), redirects
   from an allowed host to a disallowed one, DNS names resolving to internal addresses, embedded
   credentials/ports/IPv6 forms. Stop once one clear effect is proven.
4. Controls: URL pointing to an allowed external host (no internal effect), blocked scheme, and
   URL-encoded variant that should fail.
5. Confirm the effect is server-side (callback received from target IP/infra; or response contains
   internal data you are authorized to see). Include 2 consistent trials.

## Candidate

class `ssrf`; checks (callback_received_from_target, internal_data_observed or port/timing proof),
controls (benign_url_no_callback, redirect_blocked), trials, evidence ops. Avoid exfiltrating secrets;
redact any sensitive internal response in the report.
