---
name: cvss
description: Score validated findings with CVSS v3.1 using the deterministic calculator and consistent metric choices. Use during candidate creation and reporting.
---

# CVSS v3.1

Use `hackbot cvss 'CVSS:3.1/AV:..'`, never mental math.

## Base metrics quick guide

- **AV**: `N` network (typical web), `A` adjacent, `L` local, `P` physical.
- **AC**: `L` low (no special conditions), `H` high (needs winning race, specific config, MITM).
- **PR**: `N` none, `L` low (any normal account), `H` high (admin). Scope-changed uses different weights.
- **UI**: `N` none, `R` required (victim clicks/loads something — typical reflected XSS, CSRF).
- **S**: `U` unchanged (same security authority), `C` changed (crosses trust boundary, e.g. XSS on main origin executing in victim browser affecting the site).
- **C/I/A**: `H` high, `L` low, `N` none — score demonstrated impact, not hypothetical worst case.

## Common patterns (verify with tool)

- Reflected XSS (no sensitive prefs): `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` = 6.1 medium
- Stored XSS affecting other users/session: often `S:C/C:H/I:H` or `C:L` depending on proof.
- IDOR read of another user's PII: `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` = 6.5 medium (PR:L because attacker has an account).
- Unauthenticated IDOR read: PR:N, C:H → 7.5 high.
- Auth bypass to admin: PR:N/PR:L with C:H/I:H → high/critical.
- Open redirect: often low/medium depending on demonstrated impact (e.g. OAuth token theft).
- CORS arbitrary origin with credentials + sensitive data: PR:N/UI:R? (victim visits attacker page) → S:C/C:H.
- SSRF to internal metadata with creds: high/critical depending on scope change.
- CSRF on state change: PR:N/UI:R/S:U/I:L or I:H depending on demonstrated effect.

## Rules

- Temporal metrics optional: `E:P` PoC, `RC:C` confirmed (from validator).
- Be conservative: if impact is not demonstrated in checks, don't inflate C/I/A or S:C.
- The validator downgrades invalid vectors; `report` uses score/severity from the vector.
- `hackbot cvss --help-metrics` prints all allowed values.
