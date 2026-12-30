---
name: idor-authz
description: BOLA/IDOR and broken function-level authorization testing with two accounts, expectation matrices, response diffs and controls. Use for object IDs, API actions, role boundaries and admin routes.
---

# IDOR / authorization testing

## Setup

- Need at least two test accounts with different owners/roles (labels from target brief).
- Map actions from `recon/endpoints.json` + JS `network_url` observations: object IDs, user IDs,
  slugs, nested resources, HTTP methods.
- Record the normal (authorized) behavior first: status, body shape, key fields, length. Use
  `hackbot request` so each observation has an op ID.

## Expectation matrix

Write JSON (see `hackbot/analysis/authz.py` docstring):

```json
{
  "feature": "Project settings",
  "roles": ["anonymous", "user_a", "user_b", "admin"],
  "expectations": [{"action": "GET /api/projects/{id}", "anonymous": "deny", "user_a": "allow", "user_b": "deny", "admin": "allow"}],
  "observations": [{"action": "GET /api/projects/{id}", "role": "user_b", "observed": "allow", "op_id": "op_014"}]
}
```

Run `hackbot authz matrix.json`. `bypass_suspected` is a lead only.

## Confirm

- Use account B's session on account A's object. A 200 with an empty/error JSON body is a normal deny.
- Run `hackbot diff --op-a <own_ok> --op-b <cross_user>`; check whether sensitive fields are present.
- Controls: same token without resource ID, wrong ID (404), unauthenticated request (401/302),
  and owner request as baseline. At least 2 trials.
- Also test method variations (GET vs POST/PUT/DELETE/PATCH), content-type swaps, ID formats
  (numeric ±1, UUID from response, nested `/users/{me}/...`), and client-side-only role checks.
- Do NOT modify or delete real user data; for write tests use your own test objects and restore fields.

## Candidate

class `idor`/`bola`/`authz`; checks (cross_user_access_observed, sensitive_data_in_response,
owner_baseline), controls (unauthenticated_denied, wrong_id_denied, same_user_ok), trials, evidence ops.
