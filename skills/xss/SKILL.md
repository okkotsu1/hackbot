---
name: xss
description: Validate reflected, stored, DOM and postMessage XSS with context-specific payloads, execution checks, controls and repeatability. Use when reflection contexts, DOM sinks or message-handler leads exist.
---

# XSS validation

## Workflow

1. **Map context** with `hackbot reflect <op_id> <marker>` or `probe-reflect.json`:
   - `html_text`, `attr_value` (quote type, attr name, dangerous attr?), `tag`
   - `script_block`, `style_block`, `html_comment`, `rcdata`, `json_string` (+ path)
   - `encoded_in_body` (html-escaped, url-encoded, js-unicode, double-encoded)
2. **Craft payload for context** and observe how it changes:
   - HTML text: `<img src=x onerror=...>` or SVG; if `<>&"` are encoded, look for mXSS/other sinks.
   - Attribute: break quote (`"`/`'`/unquoted) and add an event handler or `href=javascript:` (URL attrs also need scheme control).
   - Script block: close string/tag (`';alert(1)//`, `</script><script>...`).
   - `javascript:` URL sinks: `href="javascript:..."` (user click / navigation).
   - DOM sinks: trace source → sink from `js-report.md`; check sanitizer bypass.
3. **Prove execution** (not just reflection): real browser/Playwright or headless DOM is ideal. Use a
   harmless marker (`alert`/dialog/JS variable) — no real harm.
4. **Control**: same request with encoded/benign marker or wrong context must NOT execute.
   Also control where payload is inert (text node only).
5. **Repeat** at least 2 trials in fresh requests.
6. Candidate JSON: class `xss`, checks (`reflection_context`, `execution_observed`, `control_not_executed`),
   controls, trials, evidence op IDs, cvss (typical reflected: `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`).
7. `hackbot validate findings/candidates/f_xxx.json --save`.

## Notes

- Reflection alone = not a finding. Encoded output = not XSS.
- Stored XSS: verify persistence and which viewers are affected; control with a viewer who should not see it.
- CSP: check header; a bypass still needs execution proof.
- If UI needs a browser login, ask human for session capture; never store passwords.
