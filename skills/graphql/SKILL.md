---
name: graphql
description: GraphQL recon and testing: introspection/schema discovery, authz per field/operation, injection via arguments, batching/aliasing and error leakage. Use when /graphql or graphql-like endpoints exist.
---

# GraphQL

Reference: *Black Hat GraphQL* (https://blackhatgraphql.com/).

## Recon

1. Find endpoints: `/graphql`, `/api/graphql`, `/query`, `/gql`, `/v1/graphql`; check `recon/endpoints.json`
   and JS `network_url` observations.
2. Try introspection (`{__schema{types{name fields{name args{name type{name kind ofType{name}}}}}}}`).
   If disabled, try field suggestions / error messages / clairvoyance-style hints (a few requests,
   not enumeration bursts).
3. Record schema/method/headers in `APPLICATION.md` with op IDs.

## Testing

- Authorization per operation/field: query the same object/field with account B's token vs account A's
  object; check whether fields the UI hides are still resolvable (mass assignment via mutations).
- Input injection: string args reaching DB/OS/template (boolean/time differential with controls).
- Aliasing/batching: can you bypass rate limits or fetch many objects? (Only as proof, low volume.)
- Errors: verbose error messages leaking stack traces/paths/DB info; note as info unless exploitable.
- CSRF on GET queries / content-type confusion (form-encoded GraphQL) if auth is cookie-based.
- Disable introspection claim is not security; a finding needs an actual authz/injection effect.

Candidate: class `graphql-authz`/`graphql-injection`; checks (cross_user_field_observed or differential),
controls (unauthenticated denied, own baseline), trials, evidence op IDs.
