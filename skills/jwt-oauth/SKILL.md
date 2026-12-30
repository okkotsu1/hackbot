---
name: jwt-oauth
description: JWT and OAuth/OIDC testing with server-side enforcement proof: alg confusion, signature verification, claim trust, redirect URI, state, scope and token audience. Use on auth flows and API auth.
---

# JWT / OAuth

## JWT

1. Capture a token from your own session (never paste raw tokens into git-tracked notes — the
   evidence layer redacts headers; for bodies use placeholders/lengths).
2. Decode header/payload (base64url) and record claims, `alg`, `kid`, issuer/audience/exp.
3. Test only server enforcement:
   - `alg: none` / case variants → does the protected endpoint accept?
   - signature removed / modified payload → must be rejected (if accepted = finding).
   - claim trust: change `role`/`sub`/`email`/`tenant` in a *validly re-signed? no* — only if you have
     a legitimate way (e.g. your own key, weak secret crackable within rules) or compare two accounts'
     token claim semantics.
   - `kid`/`jku`/`x5u` injection only if rules allow and no external systems harmed.
4. Control: tampered token must be rejected; original token must still work; expired token rejected.

## OAuth/OIDC

- Check `redirect_uri` validation (exact vs prefix vs path traversal), `state` presence/validation,
  PKCE (`code_challenge_method`), response type, mix-up, open redirect chaining, scope escalation.
- Prove with a **second test account**: attacker account's code/token must not access victim's resources
  or the flow must leak a victim code/token to an attacker-controlled redirect you own.
- Controls: unmodified redirect URI rejected, wrong state rejected.

Candidate class `jwt`/`oauth`; checks server-side effects, controls, trials, evidence op IDs.
