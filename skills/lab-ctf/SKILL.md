---
name: lab-ctf
description: Blackbox Arena CTF playbook: rules, flag ordering, instance handling, fast recon/exploitation loop and lab-to-lab learning. Use only on your own BB Arena instance.
---

# Blackbox Arena CTF

Rules (recap, verify on the platform): own instance only, no DoS, scanners/agents allowed, one lab
active at a time, 90-minute starts extendable to 4h, 12 instance-hours/day, 4 flags per lab earned
in order, flags `BBCTF{...}`, never share instance address or flags.

## Per-lab flow

1. Create target with `--variant blackbox-arena --allow-private` (only if the instance resolves to a
   private/loopback address). Add any card-listed hosts to `scope.json`.
2. `hackbot loop --target bb-<lab> --backend claude --iterations 10 --time 90 --max-reflect 25`
   (or run `recon`, `probe`, `worker` steps manually).
3. Read `recon/SUMMARY.md`, `js-report.md`, `findings/observations.json`, `hypotheses.json`.
4. Hunt rung 1 flag. On capture, `[FLAG] BBCTF{...}` is printed and stored in `findings/flags.json`
   with op ID + URL; the response preview in `evidence/ops/<op>.json` often hints at the next rung.
5. Add next objective as a hypothesis or use:
   `hackbot worker exploiter --target bb-<lab> --mission "Find the next flag; previous flag came from ... (op_xxx)" --backend claude`.
6. Repeat until 4 flags or time budget; `hackbot report --target bb-<lab>`.

## Fast lab priorities

- Source maps / JS endpoints / robots / sitemap (recon captures these automatically).
- Reflections → context-specific XSS; postMessage handlers with tainted sinks.
- Authz: create two accounts if registration exists; test IDOR on API endpoints from JS.
- Common lab rung themes: client-side prototype pollution / DOM XSS, weak JWT/session, SSRF,
  SQLi, SSTI, file upload/path traversal, race conditions, request smuggling (only if hinted).
- Read the flag's surrounding page/message — labs usually name the next objective.

## Rules discipline

- Low request rate (a few rps) — labs are small.
- No DoS payloads; no brute force of flags; no attacking the platform.
- Keep the workspace private; review before sharing any report/export.
